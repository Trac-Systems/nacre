//! Private candidate and prefix application over a pinned store release.
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::declaration::GrowthCheck;
use crate::operation::axis_length;
use nacre_store::{
    ChargePlan, Layout, Manifest, ParentEmbedding, PinnedVersion, Store, StructuralPlan,
    chunk_hash, validate_scored_bytes, zero_hash,
};

use crate::{
    AdmittedDeclaration, Binding, Charge, CheckedDeclaration, EditPayload, Error, Hash, Limits,
    Mode, Op, PayloadUsage, Region, Result, TrialContext, ZeroTarget, add, bound, float, host,
};

/// The historical-size rule is independent of kind and measured quality.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PruneCredit {
    pub saved_cells: u128,
    pub credit: u64,
    pub minimum: u128,
}

pub fn prune_credit(minimum: u128, size: u128, cells_per_tick: u128) -> Result<PruneCredit> {
    if !(1..=1u128 << 32).contains(&cells_per_tick) {
        return Err(Error::Invalid("CellsPerTick"));
    }
    let next = minimum.min(size);
    let saved_cells = minimum - next;
    let credit =
        u64::try_from(saved_cells / cells_per_tick).map_err(|_| Error::Limit("prune credit"))?;
    Ok(PruneCredit {
        saved_cells,
        credit,
        minimum: next,
    })
}

/// The floor of the cube root of `value`.
pub fn icbrt(value: u128) -> u128 {
    // The cube root of u128::MAX is below 2^43.
    let (mut low, mut high) = (0u128, 1u128 << 43);
    while high - low > 1 {
        let mid = (low + high) / 2;
        let fits = mid
            .checked_mul(mid)
            .and_then(|square| square.checked_mul(mid))
            .is_some_and(|cube| cube <= value);
        if fits {
            low = mid;
        } else {
            high = mid;
        }
    }
    low
}

/// The 04 growth charge K in gain ticks for `added = S′ − min(S, S′)`
/// cells over the preceding accepted size S, in exact u128 with
/// `m = max(S, GrowthCells)`:
/// `A1 = ceil(added × GrowthCells / m)`,
/// `R = icbrt(floor(2^90 × GrowthCells / m))` and
/// `K = ceil(A1 × R / (2^30 × GrowthCellsPerTick))`.
/// At and below GrowthCells, R = 2^30 and `K = ceil(added /
/// GrowthCellsPerTick)`; above it the charge per added fraction of the
/// model falls with the cube root of S. Zero for an edit that does not grow.
pub fn growth_charge(
    size: u128,
    candidate_size: u128,
    growth_cells: u128,
    growth_cells_per_tick: u128,
) -> Result<u64> {
    if growth_cells == 0 || growth_cells >= 1 << 32 {
        return Err(Error::Invalid("GrowthCells"));
    }
    if growth_cells_per_tick == 0 || growth_cells_per_tick > 1 << 32 {
        return Err(Error::Invalid("GrowthCellsPerTick"));
    }
    let added = candidate_size - size.min(candidate_size);
    if added == 0 {
        return Ok(0);
    }
    let scale = size.max(growth_cells);
    let limit = || Error::Limit("growth charge");
    let relative = added
        .checked_mul(growth_cells)
        .ok_or_else(limit)?
        .div_ceil(scale);
    // 2^90 × GrowthCells < 2^122.
    let rate = icbrt((growth_cells << 90) / scale);
    let charge = relative
        .checked_mul(rate)
        .ok_or_else(limit)?
        .div_ceil(growth_cells_per_tick << 30);
    u64::try_from(charge).map_err(|_| limit())
}

/// The refusal of a growing edit whose gain does not exceed its growth
/// charge K.
pub const UNPAID_GROWTH: &str = "the gain does not pay for the added size";

/// The paid gain `G = D + C − K` to use with the measured uncertainty and
/// all 05/06 guards, computed exactly with K kept wide. D < 0 is refused
/// whatever C covers, and D = 0 needs both S′ < S and C > 0. G must be a
/// positive u64: an edit whose `D + C` does not exceed K is refused with
/// [`UNPAID_GROWTH`]. The caller evaluates the floor, target and guards
/// with this same gain, C and K outside the uncertainty.
pub fn credited_gain(
    quality: i64,
    old_size: u128,
    new_size: u128,
    credit: u64,
    charge: u64,
) -> Result<u64> {
    if quality < 0 || (quality == 0 && (new_size >= old_size || credit == 0)) {
        return Err(Error::Invalid("nonqualifying paired quality gain"));
    }
    let gross = add(quality as u128, u128::from(credit))?;
    let charge = u128::from(charge);
    if gross <= charge {
        return Err(Error::Invalid(UNPAID_GROWTH));
    }
    u64::try_from(gross - charge).map_err(|_| Error::Limit("credited gain"))
}

/// The refusal of a standalone repair larger than the preceding model.
pub const REPAIR_GROWTH: &str = "a standalone repair may not grow the model";

/// The growth pricing bound in the activated rules: 04 GrowthCells and
/// GrowthCellsPerTick. Rules that predate these rows ([`GrowthRate::NONE`])
/// charge nothing, so replay keeps the pricing a block was made under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrowthRate {
    pub cells: u128,
    pub cells_per_tick: u128,
}

impl Default for GrowthRate {
    fn default() -> Self {
        Self {
            cells: 549_913_472,
            cells_per_tick: 5124,
        }
    }
}

impl GrowthRate {
    /// The rate of rules without the two 04 growth rows: no charge.
    pub const NONE: Self = Self {
        cells: 0,
        cells_per_tick: 0,
    };

    /// K for S′ over S, as [`growth_charge`], and zero under [`Self::NONE`].
    pub fn charge(&self, size: u128, candidate_size: u128) -> Result<u64> {
        if *self == Self::NONE {
            return Ok(0);
        }
        growth_charge(size, candidate_size, self.cells, self.cells_per_tick)
    }
}

/// The 04 price of one applied edit on the actual preceding accepted record:
/// the allocated sizes S and S′, the record low it was priced from, the
/// credit and next low it would install, and the growth charge. It is fixed
/// at application and independent of the measured quality, the floor and the
/// guards. The 06 credited decision reads it after the comparison is scored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EditPrice {
    /// S, the allocated size of the preceding accepted prefix.
    pub size: u128,
    /// The record low through the preceding accepted prefix.
    pub minimum: u128,
    /// S′, the allocated size of the candidate.
    pub candidate_size: u128,
    /// C and `min(minimum, S′)`, with no carried remainder.
    pub credit: PruneCredit,
    /// K, the gain ticks charged for `S′ − min(S, S′)` added cells.
    pub charge: u64,
}

impl EditPrice {
    pub fn new(
        size: u128,
        minimum: u128,
        candidate_size: u128,
        cells_per_tick: u128,
        growth: GrowthRate,
    ) -> Result<Self> {
        Ok(Self {
            size,
            minimum,
            candidate_size,
            credit: prune_credit(minimum, candidate_size, cells_per_tick)?,
            charge: growth.charge(size, candidate_size)?,
        })
    }

    /// S′ < S, the strict reduction a zero-quality edit needs.
    pub fn shrinks(&self) -> bool {
        self.candidate_size < self.size
    }

    /// S′ > S, an edit the growth charge K applies to.
    pub fn grows(&self) -> bool {
        self.candidate_size > self.size
    }

    /// `G = D + C − K` under the 04 sign and size rules, as [`credited_gain`].
    pub fn gain(&self, quality: i64) -> Result<u64> {
        credited_gain(
            quality,
            self.size,
            self.candidate_size,
            self.credit.credit,
            self.charge,
        )
    }

    /// The record an accepted edit leaves for the next one: S′ and the new low,
    /// installed even when C rounds to zero.
    pub fn next(&self) -> (u128, u128) {
        (self.candidate_size, self.credit.minimum)
    }
}

/// Aggregate charges from accepted transitions, without cancellation or a
/// discount for repeated fields. Score work and the rest of the block budget
/// are checked by the 06 caller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrefixUsage {
    pub edits: u128,
    pub charge: Charge,
    pub payload_bytes: u128,
    pub products: u128,
    pub operations: u128,
    pub uses: u128,
    pub declaration_bytes: u128,
    pub destination_cells: u128,
    pub values: u128,
    pub max_rank: u128,
    pub max_source_cells: u128,
    pub structural_cells: u128,
}
impl PrefixUsage {
    fn with_edit(
        mut self,
        charge: Charge,
        payload: PayloadUsage,
        declaration: &CheckedDeclaration,
        limits: &Limits,
    ) -> Result<Self> {
        self.edits = add(self.edits, 1)?;
        bound(self.edits, limits.edits, "block edits")?;
        self.charge.accumulate(charge, limits.chunks)?;
        self.payload_bytes = add(self.payload_bytes, payload.bytes)?;
        bound(
            self.payload_bytes,
            limits.block_payload_bytes,
            "block payload bytes",
        )?;
        self.products = add(self.products, payload.products)?;
        bound(self.products, limits.block_products, "block products")?;
        for (total, added, cap, name) in [
            (
                &mut self.operations,
                payload.operations,
                limits.operations,
                "block operations",
            ),
            (
                &mut self.uses,
                declaration.declaration().uses.len() as u128,
                limits.uses,
                "block uses",
            ),
            (
                &mut self.declaration_bytes,
                declaration.encoded_bytes(),
                limits.declaration_bytes,
                "block declaration bytes",
            ),
            (
                &mut self.destination_cells,
                payload.destination_cells,
                limits.cells,
                "block destination cells",
            ),
            (
                &mut self.values,
                payload.values,
                limits.values,
                "block F values",
            ),
            (
                &mut self.structural_cells,
                declaration.structural_cells(),
                limits.structural_cells,
                "block structural cells",
            ),
        ] {
            *total = add(*total, added)?;
            bound(*total, cap, name)?;
        }
        self.max_rank = self.max_rank.max(payload.max_rank);
        self.max_source_cells = self.max_source_cells.max(payload.max_source_cells);
        Ok(self)
    }
}

/// Distinct, non-synthesized raw fields in the current target that are absent
/// from the pinned payment parent's manifest. Bytes are immutable, and a
/// candidate shares previously staged bytes with its prefix.
pub type Fields = BTreeMap<Hash, Arc<[u8]>>;

/// Local phase timings for a successful application. No consensus rule
/// consumes timings or memory sizes.
#[derive(Clone, Copy, Debug, Default)]
pub struct ApplicationMeasurement {
    pub validation: Duration,
    pub initialization: Duration,
    pub ordinary_writes: Duration,
    pub footprint_verification: Duration,
}

/// Block-wide input for 06 useful data delivery. Destinations contain only
/// accepted positive-quality comparisons, in accepted then operation order.
/// The chain gates use of the observation on its own bond and finality checks.
pub struct DeliveryInputs<'a> {
    prefix: &'a Prefix,
    embedding: ParentEmbedding<'a>,
    destinations: Vec<Vec<Region>>,
}

impl DeliveryInputs<'_> {
    pub fn destinations(&self) -> &[Vec<Region>] {
        &self.destinations
    }

    pub fn manifest(&self) -> &Manifest {
        self.prefix.manifest()
    }

    /// Visit corresponding mapped parent and final fields at a final local
    /// address. Equal digests require no data reads.
    pub fn changed_field(
        &self,
        ordinal: usize,
        chunk: usize,
    ) -> nacre_store::Result<Option<nacre_store::FieldPair>> {
        let Some(before) = self
            .embedding
            .changed_field(ordinal, chunk, |digest, length| {
                Ok(self
                    .prefix
                    .parent
                    .store()
                    .read_field(digest, length)?
                    .into())
            })?
        else {
            return Ok(None);
        };
        let tensor = &self.manifest().tensors()[ordinal];
        let digest = tensor.chunks()[chunk];
        let after = match self.prefix.fields.get(&digest) {
            Some(bytes) => Arc::clone(bytes),
            None => self
                .prefix
                .parent
                .store()
                .read_field(digest, tensor.geometry().chunk_elements(chunk)?)?
                .into(),
        };
        Ok(Some(nacre_store::FieldPair { before, after }))
    }
}

fn read_target_field(
    store: &Store,
    manifest: &Manifest,
    fields: &Fields,
    digest: Hash,
) -> Result<Arc<[u8]>> {
    let &length = manifest
        .fields()
        .get(&digest)
        .ok_or(Error::Invalid("field not referenced by target"))?;
    if let Some(bytes) = fields.get(&digest) {
        return Ok(Arc::clone(bytes));
    }
    Ok(store.read_field(digest, length)?.into())
}

/// An applied edit, awaiting scoring/acceptance. The complete target can be
/// read directly from this private overlay and its original store. No files,
/// locks or minimum have changed yet. Drop on any failed validation.
#[derive(Debug)]
pub struct Candidate {
    base_revision: Arc<()>,
    admission: AdmittedDeclaration,
    store: Store,
    manifest: Manifest,
    fields: Fields,
    charge: Charge,
    usage: PayloadUsage,
    prefix_usage: PrefixUsage,
    price: EditPrice,
    writes: Vec<Binding>,
    reads: Vec<Binding>,
    destinations: Vec<Binding>,
    measurement: ApplicationMeasurement,
}
impl Candidate {
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn fields(&self) -> &Fields {
        &self.fields
    }
    pub fn read_field(&self, digest: Hash) -> Result<Arc<[u8]>> {
        read_target_field(&self.store, &self.manifest, &self.fields, digest)
    }
    pub fn charge(&self) -> Charge {
        self.charge
    }
    pub fn usage(&self) -> PayloadUsage {
        self.usage
    }
    pub fn measurement(&self) -> ApplicationMeasurement {
        self.measurement
    }
    /// Retained raw field payloads in the candidate overlay. Earlier
    /// prefixes may share these immutable buffers.
    pub fn retained_overlay_bytes(&self) -> u128 {
        self.fields.values().map(|field| field.len() as u128).sum()
    }
    pub fn prefix_usage(&self) -> PrefixUsage {
        self.prefix_usage
    }
    pub fn credit(&self) -> PruneCredit {
        self.price.credit
    }
    /// The price of this candidate on the prefix it was applied to.
    pub fn price(&self) -> EditPrice {
        self.price
    }
    pub fn gain(&self, quality: i64) -> Result<u64> {
        self.price.gain(quality)
    }
}

/// One provisional block prefix rooted at an authenticated, pinned release.
/// Every accepted touch after the trial anchor on the checked branch:
/// ordinary edits and standalone repairs alike, including no-op touches and
/// restorations. A prediction of the parent model grants no rebase
/// permission and never removes a touch.
#[derive(Clone, Debug, Default)]
pub struct Intervening {
    pub structure: bool,
    pub writes: Vec<Binding>,
    pub reads: Vec<Binding>,
}

impl Intervening {
    /// Record one landed prefix. `structural` is its authenticated
    /// structural flag. An intervening structural edit stales older attempts.
    pub fn record(&mut self, landed: &Prefix, structural: bool) -> Result<()> {
        let (writes, reads) = (landed.accepted_writes(), landed.accepted_reads());
        self.writes
            .try_reserve(writes.len())
            .and_then(|()| self.reads.try_reserve(reads.len()))
            .map_err(|_| Error::Limit("allocation"))?;
        self.structure |= structural;
        self.writes.extend_from_slice(writes);
        self.reads.extend_from_slice(reads);
        Ok(())
    }
}

/// Apply and score candidates against this state. Only explicitly accepted
/// candidates advance it; dropping the entire prefix rolls back every edit.
/// Publication of the final manifest and fields is part of 06 settlement.
#[derive(Debug)]
pub struct Prefix {
    parent: PinnedVersion,
    context: TrialContext,
    inclusion_height: u64,
    limits: Limits,
    manifest: Manifest,
    fields: Fields,
    writes: Vec<Binding>,
    reads: Vec<Binding>,
    accepted: Vec<AdmittedDeclaration>,
    intervening_writes: Vec<Binding>,
    intervening_reads: Vec<Binding>,
    productive_candidates: Vec<Vec<Binding>>,
    minimum: u128,
    usage: PrefixUsage,
    revision: Arc<()>,
}

impl Prefix {
    /// Use the pinned trial anchor A and its historical minimum even when
    /// payments have advanced P. The caller verifies the branch and schedule
    /// under 06 before passing the candidate block's actual height h and
    /// the historical service reserve at the opening parent.
    pub fn new(
        anchor: &PinnedVersion,
        context: TrialContext,
        inclusion_height: u64,
        limits: Limits,
        historical_minimum: u128,
    ) -> Result<Self> {
        context.check_anchor(anchor)?;
        if !(context.first_inclusion..=context.last_inclusion).contains(&inclusion_height) {
            return Err(Error::Stale("outside trial inclusion window"));
        }
        limits.validate()?;
        if historical_minimum == 0 || historical_minimum > anchor.manifest().stats().parameters {
            return Err(Error::Invalid("historical minimum"));
        }
        Ok(Self {
            parent: anchor.clone(),
            context,
            inclusion_height,
            limits,
            manifest: anchor.manifest().clone(),
            fields: Fields::new(),
            writes: Vec::new(),
            reads: Vec::new(),
            accepted: Vec::new(),
            intervening_writes: Vec::new(),
            intervening_reads: Vec::new(),
            productive_candidates: Vec::new(),
            minimum: historical_minimum,
            usage: PrefixUsage::default(),
            revision: Arc::new(()),
        })
    }
    /// Root a payment prefix at the checked live parent. The caller verifies
    /// ancestry, Net and rules and supplies every accepted touch after A,
    /// including no-op touches and restorations, from the checked branch.
    pub fn from_live_parent(
        anchor: &PinnedVersion,
        parent: &PinnedVersion,
        context: TrialContext,
        limits: Limits,
        historical_minimum: u128,
        intervening_structure: bool,
        intervening_writes: Vec<Binding>,
    ) -> Result<Self> {
        let a = anchor.release();
        let p = parent.release();
        context.check_anchor(anchor)?;
        if p.network != a.network
            || p.fork != a.fork
            || p.point.height < a.point.height
            || (p.point.height == a.point.height && p != a)
            || intervening_structure
            || parent.manifest().config() != anchor.manifest().config()
        {
            return Err(Error::Stale("live parent layout or release"));
        }
        let height = p
            .point
            .height
            .checked_add(1)
            .ok_or(Error::Limit("inclusion height"))?;
        let mut prefix = Self::new(anchor, context, height, limits, historical_minimum)?;
        prefix.parent = parent.clone();
        prefix.manifest = parent.manifest().clone();
        prefix.intervening_writes = intervening_writes;
        Ok(prefix)
    }
    /// Root a landing at the checked live parent with the complete history
    /// of intervening touches since A, including every repair.
    pub fn from_intervening(
        anchor: &PinnedVersion,
        parent: &PinnedVersion,
        context: TrialContext,
        limits: Limits,
        historical_minimum: u128,
        history: &Intervening,
    ) -> Result<Self> {
        Ok(Self::from_live_parent(
            anchor,
            parent,
            context,
            limits,
            historical_minimum,
            history.structure,
            history.writes.clone(),
        )?
        .with_intervening_reads(history.reads.clone()))
    }
    /// Supply every accepted ordinary read after A from the same checked
    /// branch. Strict inclusion rejects a write, including an implicit
    /// structural dependency, that overlaps one of them; reads coexist.
    pub fn with_intervening_reads(mut self, intervening_reads: Vec<Binding>) -> Self {
        self.intervening_reads = intervening_reads;
        self
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn fields(&self) -> &Fields {
        &self.fields
    }
    pub fn read_field(&self, digest: Hash) -> Result<Arc<[u8]>> {
        read_target_field(self.parent.store(), &self.manifest, &self.fields, digest)
    }
    pub fn context(&self) -> TrialContext {
        self.context
    }
    pub fn inclusion_height(&self) -> u64 {
        self.inclusion_height
    }
    pub fn minimum(&self) -> u128 {
        self.minimum
    }
    pub fn usage(&self) -> PrefixUsage {
        self.usage
    }

    pub fn decode_payload(&self, bytes: &[u8]) -> Result<EditPayload> {
        let mut remaining = self.limits;
        remaining.payload_bytes = remaining
            .payload_bytes
            .min(remaining.block_payload_bytes - self.usage.payload_bytes);
        remaining.products = remaining
            .products
            .min(remaining.block_products - self.usage.products);
        remaining.operations -= self.usage.operations;
        remaining.cells -= self.usage.destination_cells;
        remaining.values -= self.usage.values;
        EditPayload::decode_remaining(bytes, &remaining)
    }
    pub fn accepted_writes(&self) -> &[Binding] {
        &self.writes
    }
    /// Ordinary reads of the accepted candidates, kept for later strict checks.
    pub fn accepted_reads(&self) -> &[Binding] {
        &self.reads
    }

    pub fn delivery_inputs(&self) -> Result<DeliveryInputs<'_>> {
        let ordinals = self
            .manifest
            .tensors()
            .iter()
            .enumerate()
            .map(|(i, tensor)| (tensor.name(), i))
            .collect::<BTreeMap<_, _>>();
        let destinations = self
            .productive_candidates
            .iter()
            .map(|entry| {
                entry
                    .iter()
                    .map(|binding| {
                        let ordinal = ordinals
                            .get(binding.name.as_str())
                            .ok_or(Error::Stale("missing delivery owner"))?;
                        Ok(binding.rebind_at(&self.manifest, *ordinal)?)
                    })
                    .collect::<Result<_>>()
            })
            .collect::<Result<_>>()?;
        Ok(DeliveryInputs {
            prefix: self,
            embedding: ParentEmbedding::new(self.parent.manifest(), &self.manifest)?,
            destinations,
        })
    }

    /// Validate the exact public 04 ID and length carried by the authenticated
    /// commitment and reveal. The chain checks the reveal's draw and signature
    /// before calling, then scores this result against the live prefix.
    pub fn apply_revealed(
        &self,
        admitted: &AdmittedDeclaration,
        payload: &EditPayload,
        payload_id: Hash,
        length: u64,
    ) -> Result<Candidate> {
        let started = Instant::now();
        let (actual_id, usage) = payload.id_and_usage(&self.limits)?;
        if actual_id != payload_id || usage.bytes != u128::from(length) {
            return Err(Error::Invalid("revealed payload ID or length"));
        }
        self.apply_checked_payload(admitted, payload, usage, started, None)
    }

    /// Check the exact anchor, rules, start and trial, reconstruct the reservation, and
    /// execute ordinary writes against the *frozen* post-structure, pre-write
    /// prefix. Even when two writes share a chunk, they are applied to
    /// disjoint logical cells, and Copy and LowRankAdd read only this base.
    pub fn apply(
        &self,
        admitted: &AdmittedDeclaration,
        payload: &EditPayload,
    ) -> Result<Candidate> {
        self.apply_with_growth(admitted, payload, None)
    }

    /// Recheck the caller's growth limits against each live intermediate
    /// shape before initializing any fields.
    pub fn apply_with_growth(
        &self,
        admitted: &AdmittedDeclaration,
        payload: &EditPayload,
        growth: Option<&GrowthCheck<'_>>,
    ) -> Result<Candidate> {
        let started = Instant::now();
        self.apply_checked_payload(
            admitted,
            payload,
            payload.usage(&self.limits)?,
            started,
            growth,
        )
    }

    fn apply_checked_payload(
        &self,
        admitted: &AdmittedDeclaration,
        payload: &EditPayload,
        usage: PayloadUsage,
        started: Instant,
        growth: Option<&GrowthCheck<'_>>,
    ) -> Result<Candidate> {
        let checked = admitted.checked();
        if checked.context != self.context {
            return Err(Error::Stale("inclusion context"));
        }
        for earlier in &self.accepted {
            let earlier = earlier.checked();
            if earlier.limits != checked.limits {
                return Err(Error::Stale("registration limits"));
            }
            if earlier.conflicts(checked) {
                return Err(Error::Stale("prior accepted dependency"));
            }
        }
        if !checked.declaration.rebase {
            checked.check_intervening(
                [self.intervening_writes.as_slice()],
                [self.intervening_reads.as_slice()],
            )?;
        }
        let declaration =
            payload.declaration_inner(self.context.anchor.point.height, &self.limits)?;
        if declaration != checked.declaration {
            return Err(Error::Invalid("payload declaration mismatch"));
        }
        let structure =
            declaration.prepare_structure(&self.manifest, self.context, &self.limits, growth)?;
        let (regions, destinations, plan) = match &structure {
            Some(structure) => {
                if declaration.rebase {
                    checked.check_mapped_writes(
                        &self.intervening_writes,
                        self.parent.manifest().config(),
                        structure.layout().config(),
                    )?;
                }
                self.preflight(checked, structure.layout(), Some(structure))?
            }
            None => self.preflight(checked, &self.manifest, None)?,
        };
        if structure.as_ref().map_or(0, StructuralPlan::cells) != checked.structural_cells() {
            return Err(Error::Stale("changed structural cells"));
        }
        if plan.charge() != checked.charge || usage.destination_cells != checked.destination_cells {
            return Err(Error::Stale("changed declared charge"));
        }
        let prefix_usage = self
            .usage
            .with_edit(plan.charge(), usage, checked, &self.limits)?;
        bound(
            prefix_usage.edits,
            checked.limits.winners,
            "listed openings",
        )?;
        bound(
            prefix_usage.uses,
            checked.limits.declared_uses,
            "listed uses",
        )?;
        let validation = started.elapsed();
        let started = Instant::now();
        // All shape, dependency and cumulative charge checks precede any
        // structural initialization or ordinary write.
        let initialized = structure
            .as_ref()
            .map(|plan| self.initialize(plan))
            .transpose()?;
        let (post, post_fields) = initialized
            .as_ref()
            .map_or((&self.manifest, &self.fields), |(manifest, fields)| {
                (manifest, fields)
            });
        let initialization = started.elapsed();
        let started = Instant::now();
        let mut base = Frozen::new(self.parent.store(), post, post_fields);
        let mut staged = Staged::default();
        let rebound = declaration
            .uses
            .iter()
            .zip(regions.iter().zip(&checked.accesses))
            .map(|(entry, bound)| ((entry.mode, &entry.region), bound))
            .collect::<HashMap<_, _>>();
        let mut delivery_destinations = Vec::new();
        delivery_destinations
            .try_reserve_exact(destinations.len())
            .map_err(|_| Error::Limit("allocation"))?;
        for op in payload.operations.iter().skip(declaration.changes.len()) {
            let dst = op
                .destination()
                .ok_or(Error::Invalid("expected ordinary operation"))?;
            let (dst, access) = rebound
                .get(&(Mode::Write, dst))
                .ok_or(Error::Invalid("undeclared destination"))?;
            delivery_destinations.push(access.binding.clone());
            match op {
                Op::Replace { values, .. } => {
                    staged.write(&mut base, dst, values.iter().copied())?
                }
                Op::Copy { src, .. } => {
                    let (src, _) = rebound
                        .get(&(Mode::Read, src))
                        .ok_or(Error::Invalid("undeclared source"))?;
                    let values = base.read_region(src)?;
                    staged.write(&mut base, dst, values.into_iter())?;
                }
                Op::Zero {
                    target: ZeroTarget::Cells { .. },
                } => {
                    staged.write(&mut base, dst, std::iter::repeat_n(0, host(dst.cells()?)?))?;
                }
                Op::LowRankAdd {
                    rank,
                    left,
                    right,
                    scale,
                    ..
                } => {
                    let mut values = base.read_region(dst)?;
                    let columns = host(axis_length(&dst.axes[1])?)?;
                    float::low_rank_add(
                        &mut values,
                        columns,
                        host(u128::from(*rank))?,
                        left,
                        right,
                        *scale,
                    )?;
                    staged.write(&mut base, dst, values.into_iter())?;
                }
                _ => return Err(Error::Invalid("expected ordinary operation")),
            }
        }
        let (bits_changed, zero_to_nonzero) = staged.verify_changes(&mut base, &destinations)?;
        let size = self.manifest.stats().parameters;
        payload.check_kind(bits_changed, zero_to_nonzero, size, post.stats().parameters)?;
        let (manifest, fields) = staged.finish(&self.parent, post, post_fields)?;
        let ordinary_writes = started.elapsed();
        let started = Instant::now();
        if manifest.model_hash() == self.manifest.model_hash() {
            return Err(Error::Invalid("unchanged canonical model"));
        }
        let charge = plan.verify(&self.manifest, post, &manifest)?;
        let price = EditPrice::new(
            size,
            self.minimum,
            manifest.stats().parameters,
            self.limits.cells_per_tick,
            self.limits.growth,
        )?;
        let writes = checked
            .accesses
            .iter()
            .filter(|access| access.mode == Mode::Write)
            .map(|access| &access.binding)
            .chain(checked.implicit_writes())
            .cloned()
            .collect();
        let reads = checked
            .accesses
            .iter()
            .filter(|access| access.mode == Mode::Read)
            .map(|access| access.binding.clone())
            .collect();
        Ok(Candidate {
            base_revision: Arc::clone(&self.revision),
            admission: admitted.clone(),
            store: self.parent.store().clone(),
            manifest,
            fields,
            charge,
            usage,
            prefix_usage,
            price,
            writes,
            reads,
            destinations: delivery_destinations,
            measurement: ApplicationMeasurement {
                validation,
                initialization,
                ordinary_writes,
                footprint_verification: started.elapsed(),
            },
        })
    }

    fn preflight(
        &self,
        checked: &CheckedDeclaration,
        layout: &impl Layout,
        structure: Option<&StructuralPlan>,
    ) -> Result<(Vec<Region>, Vec<Region>, ChargePlan)> {
        let regions = checked.rebind_layout(layout, &[])?;
        let mut destinations = Vec::new();
        let mut sources = Vec::new();
        for (access, region) in checked.accesses.iter().zip(&regions) {
            match access.mode {
                Mode::Read => sources.push(region.clone()),
                Mode::Write => destinations.push(region.clone()),
            }
        }
        let plan = if let Some(structure) = structure {
            structure.charge(&self.manifest, &destinations, &sources, self.limits.chunks)?
        } else {
            ChargePlan::preflight_edit(
                &self.manifest,
                layout,
                None,
                &destinations,
                &sources,
                self.limits.chunks,
            )?
        };
        Ok((regions, destinations, plan))
    }

    fn initialize(&self, plan: &StructuralPlan) -> Result<(Manifest, Fields)> {
        let mut frozen = Frozen::new(self.parent.store(), &self.manifest, &self.fields);
        let mut fields = self.fields.clone();
        let manifest = plan.materialize(
            &self.manifest,
            |ordinal, j| {
                let ordinal = u64::try_from(ordinal)
                    .map_err(|_| nacre_store::Error::Limit("tensor ordinal"))?;
                frozen.field(ordinal, j)
            },
            |bytes| stage_field(&self.parent, &mut fields, bytes),
        )?;
        fields.retain(|digest, _| manifest.fields().contains_key(digest));
        Ok((manifest, fields))
    }

    /// Advance the transient prefix after the caller has checked scoring,
    /// guard results and the 06 floor/other block conditions. A candidate
    /// produced by another or an earlier prefix cannot be installed here.
    /// The caller can still discard this whole prefix on a later block error.
    pub fn accept(&mut self, candidate: Candidate, quality: i64) -> Result<u64> {
        let gain = candidate.gain(quality)?;
        self.advance(candidate, quality > 0)?;
        Ok(gain)
    }

    /// Advance the provisional prefix with an applied, priced candidate
    /// before its comparison is scored, so the next listed edit applies and
    /// prices on this one. This makes no acceptance decision: the caller
    /// decides every listed edit over its measured statistics and this same
    /// price afterwards and drops the whole prefix if any fails. `productive`
    /// marks the claimed positive-quality destinations for 06 delivery, as
    /// the decision then verifies. Returns the installed price.
    pub fn install(&mut self, candidate: Candidate, productive: bool) -> Result<EditPrice> {
        let price = candidate.price;
        self.advance(candidate, productive)?;
        Ok(price)
    }

    /// Accept a standalone repair as the only opening: a quality-preserving
    /// paired `D ≥ 0` on a changed manifest of equal or smaller size with
    /// zero credit and gain. Strict shrink and positive credit are waived
    /// here alone; growth is refused. The historical minimum is still
    /// lowered if the repair is smaller. The repair earns no useful delivery
    /// points. The caller has checked every guard, every permanent test and
    /// the outstanding behavior.
    pub fn accept_repair(&mut self, candidate: Candidate, quality: i64) -> Result<EditPrice> {
        if !self.accepted.is_empty() {
            return Err(Error::Invalid("repair is not the only opening"));
        }
        if quality < 0 {
            return Err(Error::Invalid("negative repair quality"));
        }
        if candidate.price.grows() {
            return Err(Error::Invalid(REPAIR_GROWTH));
        }
        if candidate.manifest.model_hash() == self.manifest.model_hash() {
            return Err(Error::Invalid("unchanged repair manifest"));
        }
        let price = candidate.price;
        self.advance(candidate, false)?;
        Ok(price)
    }

    /// Reconstruct the model prefix for an 08 filing. This operation checks
    /// the exact edit revision and grants no gain or settlement approval.
    pub fn advance_for_evidence(&mut self, candidate: Candidate) -> Result<()> {
        self.advance(candidate, false)
    }

    fn advance(&mut self, candidate: Candidate, productive: bool) -> Result<()> {
        if !Arc::ptr_eq(&self.revision, &candidate.base_revision) {
            return Err(Error::Stale("candidate prefix revision"));
        }
        self.writes
            .try_reserve(candidate.writes.len())
            .map_err(|_| Error::Limit("allocation"))?;
        self.reads
            .try_reserve(candidate.reads.len())
            .map_err(|_| Error::Limit("allocation"))?;
        self.accepted
            .try_reserve(1)
            .map_err(|_| Error::Limit("allocation"))?;
        if productive && !candidate.destinations.is_empty() {
            self.productive_candidates
                .try_reserve(1)
                .map_err(|_| Error::Limit("allocation"))?;
            self.productive_candidates.push(candidate.destinations);
        }
        self.manifest = candidate.manifest;
        self.fields = candidate.fields;
        self.writes.extend(candidate.writes);
        self.reads.extend(candidate.reads);
        self.accepted.push(candidate.admission);
        self.minimum = candidate.price.credit.minimum;
        self.usage = candidate.prefix_usage;
        self.revision = Arc::new(());
        Ok(())
    }
}

/// Read-only snapshot for every source and LowRankAdd destination. Keep a
/// small chunk cache so tiled reads across one vocabulary tile band avoid
/// re-reading and hashing the same field on each logical row.
struct Frozen<'a> {
    store: &'a Store,
    manifest: &'a Manifest,
    fields: &'a Fields,
    cache: VecDeque<(Hash, Arc<[u8]>)>,
}
impl<'a> Frozen<'a> {
    fn new(store: &'a Store, manifest: &'a Manifest, fields: &'a Fields) -> Self {
        Self {
            store,
            manifest,
            fields,
            cache: VecDeque::new(),
        }
    }
    fn field(&mut self, tensor: u64, chunk: usize) -> nacre_store::Result<Arc<[u8]>> {
        let index =
            usize::try_from(tensor).map_err(|_| nacre_store::Error::Limit("tensor index"))?;
        let t = self
            .manifest
            .tensors()
            .get(index)
            .ok_or(nacre_store::Error::Invalid("tensor ordinal"))?;
        let digest = *t
            .chunks()
            .get(chunk)
            .ok_or(nacre_store::Error::Invalid("chunk index"))?;
        if let Some(bytes) = self.fields.get(&digest) {
            return Ok(Arc::clone(bytes));
        }
        if let Some(position) = self.cache.iter().position(|(hash, _)| *hash == digest) {
            let entry = self.cache.remove(position).expect("located cache entry");
            let bytes = Arc::clone(&entry.1);
            self.cache.push_back(entry);
            return Ok(bytes);
        }
        let bytes: Arc<[u8]> = self
            .store
            .read_field(digest, t.geometry().chunk_elements(chunk)?)?
            .into();
        // Keep a full logical row of tiles available for each active owner.
        let cache_limit = if t.geometry().is_tiled() {
            t.shape()[1] / nacre_store::TILE_SIDE
        } else {
            nacre_store::TILES_PER_BAND
        };
        while self.cache.len() >= cache_limit {
            self.cache.pop_front();
        }
        self.cache.push_back((digest, Arc::clone(&bytes)));
        Ok(bytes)
    }
    fn read_region(&mut self, region: &Region) -> Result<Vec<u32>> {
        let length = host(region.cells()?)?;
        let mut values = Vec::new();
        values
            .try_reserve_exact(length)
            .map_err(|_| Error::Limit("allocation"))?;
        region.visit_runs(self.manifest, |j, range| {
            let field = self.field(region.tensor_id, j)?;
            values.extend(
                field[range]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|word| u32::from_le_bytes(*word)),
            );
            Ok(())
        })?;
        if values.len() != length {
            return Err(Error::Invalid("region traversal length"));
        }
        Ok(values)
    }
}

#[derive(Default)]
struct Staged {
    chunks: BTreeMap<(u64, usize), Vec<u8>>,
}
impl Staged {
    fn write(
        &mut self,
        base: &mut Frozen<'_>,
        region: &Region,
        mut values: impl Iterator<Item = u32>,
    ) -> Result<()> {
        region.visit_runs(base.manifest, |j, range| {
            let bytes = match self.chunks.entry((region.tensor_id, j)) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let field = base.field(region.tensor_id, j)?;
                    let mut bytes = Vec::new();
                    bytes
                        .try_reserve_exact(field.len())
                        .map_err(|_| nacre_store::Error::Limit("allocation"))?;
                    bytes.extend_from_slice(&field);
                    entry.insert(bytes)
                }
            };
            for word in bytes[range].as_chunks_mut::<4>().0 {
                let next = values
                    .next()
                    .ok_or(nacre_store::Error::Invalid("short replacement values"))?;
                *word = next.to_le_bytes();
            }
            Ok(())
        })?;
        if values.next().is_some() {
            return Err(Error::Invalid("surplus replacement values"));
        }
        Ok(())
    }

    /// The charge plan checks physical addresses, so even a charged chunk
    /// must be checked for changes outside its declared write rectangles.
    /// Compare final staged words with the frozen prefix, then clear exactly
    /// the cells covered by the independently rebound destinations. Reads
    /// and equal digests at other addresses grant no write permission.
    fn verify_changes(
        &self,
        base: &mut Frozen<'_>,
        destinations: &[Region],
    ) -> Result<(bool, bool)> {
        let mut changes = BTreeMap::new();
        let mut zero_to_nonzero = false;
        for (&(ordinal, j), bytes) in &self.chunks {
            let old = base.field(ordinal, j)?;
            if old.len() != bytes.len() {
                return Err(Error::Invalid("ordinary field length changed"));
            }
            if old.as_ref() == bytes.as_slice() {
                continue;
            }
            let mut cells = Vec::new();
            cells
                .try_reserve_exact(bytes.len() / 4)
                .map_err(|_| Error::Limit("allocation"))?;
            for (old, new) in old.as_chunks::<4>().0.iter().zip(bytes.as_chunks::<4>().0) {
                let old = u32::from_le_bytes(*old);
                let new = u32::from_le_bytes(*new);
                cells.push(old != new);
                zero_to_nonzero |= old & 0x7fff_ffff == 0 && new & 0x7fff_ffff != 0;
            }
            changes.insert((ordinal, j), cells);
        }
        let bits_changed = !changes.is_empty();
        for region in destinations {
            region.visit_runs(base.manifest, |j, range| {
                if let Some(cells) = changes.get_mut(&(region.tensor_id, j)) {
                    cells[range.start / 4..range.end / 4].fill(false);
                }
                Ok(())
            })?;
        }
        if changes.values().any(|cells| cells.iter().any(|&cell| cell)) {
            return Err(Error::Invalid("undeclared changed cell"));
        }
        Ok((bits_changed, zero_to_nonzero))
    }

    fn finish(
        self,
        anchor: &PinnedVersion,
        before: &Manifest,
        base_fields: &Fields,
    ) -> Result<(Manifest, Fields)> {
        if self.chunks.is_empty() {
            return Ok((before.clone(), base_fields.clone()));
        }
        let mut fields = base_fields.clone();
        let mut digests = BTreeMap::new();
        for ((ordinal, j), bytes) in self.chunks {
            // Validate every word in the entire physical chunk, including
            // adjacent values in a scorer group that crossed a write edge.
            let digest = stage_field(anchor, &mut fields, bytes)?;
            digests.insert((host(u128::from(ordinal))?, j), digest);
        }
        let ordinals = before
            .tensors()
            .iter()
            .enumerate()
            .map(|(i, t)| (t.name(), i))
            .collect::<BTreeMap<_, _>>();
        let manifest = Manifest::build(before.config().clone(), |spec, _, j| {
            let i = ordinals[spec.name.as_str()];
            Ok(digests
                .get(&(i, j))
                .copied()
                .unwrap_or(before.tensors()[i].chunks()[j]))
        })?;
        fields.retain(|digest, _| manifest.fields().contains_key(digest));
        Ok((manifest, fields))
    }
}

fn stage_field(
    anchor: &PinnedVersion,
    fields: &mut Fields,
    bytes: Vec<u8>,
) -> nacre_store::Result<Hash> {
    use nacre_store::Error;

    validate_scored_bytes(&bytes)?;
    let digest = chunk_hash(&bytes)?;
    let length = bytes.len() / 4;
    if digest == zero_hash(length)? {
        if bytes.iter().any(|&b| b != 0) {
            return Err(Error::Invalid("zero field digest collision"));
        }
    } else if let Some(&old_length) = anchor.manifest().fields().get(&digest) {
        if old_length != length || anchor.store().read_field(digest, old_length)? != bytes {
            return Err(Error::Invalid("anchor field digest collision"));
        }
    } else if let Some(old) = fields.get(&digest) {
        if old.as_ref() != bytes {
            return Err(Error::Invalid("staged field digest collision"));
        }
    } else {
        fields.insert(digest, bytes.into());
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BudgetLimits, Span};
    use nacre_model::Profile;

    const GC: u128 = 549_913_472;

    fn rate() -> GrowthRate {
        GrowthRate::default()
    }

    /// The preceding record determines the price, the record low persists
    /// across growth and growth pays K out of the gain (the
    /// 100→120→100→97→120→97 example in 04, “Kinds and prune credit”).
    #[test]
    fn edit_price_on_the_preceding_record() {
        const T: u128 = 1281;
        let price = |size, minimum, after, tick| EditPrice::new(size, minimum, after, tick, rate());
        let (mut size, mut minimum) = (100 * T, 100 * T);
        // Below GrowthCells, K = ceil(added / 5124): 25620 and 29463 cells.
        for (after, credit, charge, low) in [
            (120, 0, 5, 100),
            (100, 0, 0, 100),
            (97, 3, 0, 97),
            (120, 0, 6, 97),
            (97, 0, 0, 97),
        ] {
            let price = price(size, minimum, after * T, T).unwrap();
            assert_eq!((price.credit.credit, price.charge), (credit, charge));
            assert_eq!(price.next(), (after * T, low * T));
            assert_eq!(price.gain(4295).unwrap(), 4295 + credit - charge);
            (size, minimum) = price.next();
        }
        assert_eq!(price(120 * T, 100 * T, 97 * T, T).unwrap().credit.credit, 3);
        // One added cell costs a whole tick, and D + C must exceed K.
        let grow = price(100 * T, 100 * T, 100 * T + 1, T).unwrap();
        assert_eq!((grow.charge, grow.gain(2).unwrap()), (1, 1));
        assert!(grow.grows() && !grow.shrinks());
        assert!(matches!(grow.gain(1), Err(Error::Invalid(UNPAID_GROWTH))));
        assert!(matches!(grow.gain(0), Err(Error::Invalid(_))));
        // No carried remainder; the low is installed even when C is zero.
        let below = price(100 * T, 100 * T, 100 * T - 1, T).unwrap();
        assert_eq!((below.credit.credit, below.next().1), (0, 100 * T - 1));
        let next = price(100 * T - 1, 100 * T - 1, 97 * T, T).unwrap();
        assert_eq!(next.credit.credit, 2);
        // Prunes are unchanged: K = 0, and strict shrink and positive
        // credit are independent at D = 0.
        for (after, shrinks, credit) in [
            (100 * T, false, 0),
            (100 * T + 1, false, 0),
            (100 * T - 1280, true, 0),
            (100 * T - T, true, 1),
        ] {
            let price = price(100 * T, 100 * T, after, T).unwrap();
            assert_eq!((price.shrinks(), price.credit.credit), (shrinks, credit));
            assert_eq!(price.charge == 0, !price.grows());
            assert_eq!(price.gain(0).is_ok(), shrinks && credit > 0);
            if shrinks {
                assert_eq!(price.gain(0).ok(), (credit > 0).then_some(credit));
                assert_eq!(price.gain(5).unwrap(), 5 + credit);
            }
        }
        let above = price(100 * T, 90 * T, 95 * T, T).unwrap();
        assert!(above.shrinks() && above.credit.credit == 0 && above.gain(0).is_err());
        // D < 0 whatever C covers, and the u64 width of D + C.
        let ample = price(10_000_000, 10_000_000, 10_000_000 - 5_508_615, T).unwrap();
        assert_eq!((ample.credit.credit, ample.charge), (4300, 0));
        assert!(matches!(ample.gain(-1), Err(Error::Invalid(_))));
        for (credit, fits) in [(1u128 << 63, true), ((1 << 63) + 1, false)] {
            let price = price(credit + 1, credit + 1, 1, 1).unwrap();
            assert_eq!(price.gain(i64::MAX).is_ok(), fits);
        }
        assert!(matches!(
            price(1, 1, 0, 0),
            Err(Error::Invalid("CellsPerTick"))
        ));
        assert!(matches!(
            price(u128::MAX, u128::MAX, 0, 1),
            Err(Error::Limit("prune credit"))
        ));
        let bad = GrowthRate {
            cells: 0,
            cells_per_tick: 5124,
        };
        assert!(matches!(
            EditPrice::new(1, 1, 2, T, bad),
            Err(Error::Invalid("GrowthCells"))
        ));
        // Rules without the growth rows charge nothing.
        let free = EditPrice::new(100 * T, 100 * T, 120 * T, T, GrowthRate::NONE).unwrap();
        assert_eq!((free.charge, free.gain(4295).unwrap()), (0, 4295));
    }

    /// The 04 worked examples of K: per cell at and below GrowthCells, and
    /// per added fraction falling with the cube root of S above it.
    #[test]
    fn growth_charge_worked_examples() {
        let k = |size: u128, added: u128| rate().charge(size, size + added).unwrap();
        assert_eq!(icbrt(1 << 90), 1 << 30);
        assert_eq!(icbrt((1 << 90) - 1), (1 << 30) - 1);
        assert_eq!(
            (icbrt(0), icbrt(7), icbrt(8), icbrt(u128::MAX)),
            (0, 1, 2, 6_981_463_658_331)
        );
        for (size, added, charge) in [
            (GC, 5_499_134, 1074),
            (GC, 54_991_347, 10_733),
            (GC, GC, 107_322),
            (GC, 1 << 31, 419_103),
            (5_499_134_720, GC, 4982),
            (1_000_000_000_000, 100_000_000_000, 880),
            // One launch expert, 3hF + h + 1 cells.
            (GC, 786_945, 154),
        ] {
            assert_eq!(k(size, added), charge, "{size} +{added}");
        }
        // At and below GrowthCells, R = 2^30 and K = ceil(added / 5124).
        for (size, added) in [
            (0, 1),
            (1000, 5124),
            (1000, 5125),
            (GC / 2, 12_345_678),
            (GC - 1, 1),
            (GC, 5124),
            (GC, 5125),
            (0, GC),
            (GC - 10, 10 * GC),
        ] {
            assert_eq!(k(size, added), u64::try_from(added.div_ceil(5124)).unwrap());
        }
        // No charge without growth, and checked widths.
        assert_eq!(rate().charge(GC, GC - 1).unwrap(), 0);
        assert_eq!(rate().charge(GC, GC).unwrap(), 0);
        assert_eq!(rate().charge(1 << 80, 0).unwrap(), 0);
        assert!(k((1 << 75) - 1, 1 << 75) > 0);
        assert!(matches!(
            rate().charge(0, u128::MAX),
            Err(Error::Limit("growth charge"))
        ));
        assert!(matches!(
            growth_charge(GC, GC + 1, GC, 0),
            Err(Error::Invalid("GrowthCellsPerTick"))
        ));
    }

    #[test]
    fn staged_changes_must_stay_inside_declared_cells() {
        let path = std::env::temp_dir().join(format!("nacre-edit-cells-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        let store = Store::open(&path).unwrap();
        let manifest = Manifest::genesis(Profile::NacreTiny).unwrap();
        let fields = Fields::new();
        let mut base = Frozen::new(&store, &manifest, &fields);
        let ordinal = manifest
            .tensors()
            .iter()
            .position(|t| t.name() == "norm.weight")
            .unwrap() as u64;
        let region = |lo, hi| Region {
            tensor_id: ordinal,
            slot: None,
            axes: vec![Span { lo, hi }],
        };
        let destinations = [region(6, 8), region(2, 4)];
        let sources = [region(0, 2)];
        let plan = ChargePlan::preflight_edit(
            &manifest,
            &manifest,
            None,
            &destinations,
            &sources,
            BudgetLimits::default(),
        )
        .unwrap();
        let mut staged = Staged::default();
        for dst in &destinations {
            staged
                .write(&mut base, dst, [0x8000_0000, 0].into_iter())
                .unwrap();
        }
        assert_eq!(plan.charge().positions().unwrap(), 2);
        assert_eq!(
            staged.verify_changes(&mut base, &destinations).unwrap(),
            (true, false)
        );

        // A hidden signed-zero write in an already charged field passes the
        // digest/address check. Reject it even if the cell is a Copy source.
        for index in [0, 4, 15] {
            let bytes = staged.chunks.get_mut(&(ordinal, 0)).unwrap();
            bytes[index * 4 + 3] = 0x80;
            let digest = chunk_hash(bytes).unwrap();
            let realized = Manifest::build(manifest.config().clone(), |spec, geometry, j| {
                if spec.name == "norm.weight" {
                    Ok(digest)
                } else {
                    zero_hash(geometry.chunk_elements(j)?)
                }
            })
            .unwrap();
            assert_eq!(
                plan.verify(&manifest, &manifest, &realized).unwrap(),
                plan.charge()
            );
            assert!(matches!(
                staged.verify_changes(&mut base, &destinations),
                Err(Error::Invalid("undeclared changed cell"))
            ));
            staged.chunks.get_mut(&(ordinal, 0)).unwrap()[index * 4 + 3] = 0;
        }

        let unrelated_ordinal = manifest
            .tensors()
            .iter()
            .position(|t| t.name() == "layers.0.input_layernorm.weight")
            .unwrap() as u64;
        assert_eq!(
            manifest.tensors()[unrelated_ordinal as usize].chunks(),
            manifest.tensors()[ordinal as usize].chunks()
        );
        let mut unrelated = base.field(unrelated_ordinal, 0).unwrap().to_vec();
        unrelated[3] = 0x80;
        staged.chunks.insert((unrelated_ordinal, 0), unrelated);
        assert!(matches!(
            staged.verify_changes(&mut base, &destinations),
            Err(Error::Invalid("undeclared changed cell"))
        ));
        staged.chunks.remove(&(unrelated_ordinal, 0));

        // Fixed-layout ordinary output must keep each original field length.
        for length in [60, 68] {
            staged.chunks.insert((ordinal, 0), vec![0; length]);
            assert!(matches!(
                staged.verify_changes(&mut base, &destinations),
                Err(Error::Invalid("ordinary field length changed"))
            ));
        }
        staged.chunks.insert((ordinal, 0), vec![0; 64]);
        assert_eq!(
            staged.verify_changes(&mut base, &destinations).unwrap(),
            (false, false)
        );
        std::fs::remove_dir_all(path).unwrap();
    }
}
