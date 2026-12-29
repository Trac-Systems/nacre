//! Registration framing, fee settlement, live turns and accepted-only admission.

use std::collections::{BTreeMap, BTreeSet};

use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Reader, h, merkle_root_iter};

use crate::{
    capacity::{CapacityParameters, Exponents, ScaledLimit},
    trials::{
        TrainingContext, TrainingVersion, TrialError, TrialHeights, check_parent_landing,
        decode_context_for, encode_context, registration_order_for,
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionError {
    Framing,
    Order,
    Bounds,
    Arithmetic,
    Ineligible,
    Conflict,
    Root,
    Trial(TrialError),
}

impl From<TrialError> for AdmissionError {
    fn from(error: TrialError) -> Self {
        Self::Trial(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistrationParameters {
    pub registrations: u128,
    pub group_bytes: u128,
    pub record_bytes: u128,
    pub winners: u128,
    pub maturity: u64,
    pub free_trial: u64,
    pub commit_base: u128,
    pub commit_use: u128,
    pub commit_structure: u128,
    pub stamp_bits: u32,
    pub structure_bits: u32,
    pub free_bits: u32,
}

impl Default for RegistrationParameters {
    fn default() -> Self {
        Self {
            registrations: 4,
            group_bytes: 16 << 20,
            record_bytes: 9 << 20,
            winners: 8,
            maturity: 100,
            free_trial: 3,
            commit_base: 1_000,
            commit_use: 100,
            commit_structure: 100_000,
            stamp_bits: 20,
            structure_bits: 4,
            free_bits: 4,
        }
    }
}

impl RegistrationParameters {
    pub fn terms(
        self,
        context: TrainingContext,
        uses: u128,
        structural: bool,
    ) -> Result<(u128, u32), AdmissionError> {
        let work_only = context.start <= self.maturity || context.trial >= self.free_trial;
        let fee = if work_only {
            0
        } else {
            self.commit_use
                .checked_mul(uses)
                .and_then(|uses| uses.checked_add(self.commit_base))
                .and_then(|fee| fee.checked_add(if structural { self.commit_structure } else { 0 }))
                .ok_or(AdmissionError::Arithmetic)?
        };
        let bits = self
            .stamp_bits
            .checked_add(if structural { self.structure_bits } else { 0 })
            .and_then(|bits| bits.checked_add(if work_only { self.free_bits } else { 0 }))
            .filter(|&bits| bits <= 256)
            .ok_or(AdmissionError::Arithmetic)?;
        Ok((fee, bits))
    }
}

pub fn stamp_passes(core: &[u8], bits: u32) -> bool {
    if bits > 256 {
        return false;
    }
    let digest = h(HashContext::CommitStamp, core);
    let whole = (bits / 8) as usize;
    digest[..whole].iter().all(|&b| b == 0)
        && (bits.is_multiple_of(8) || digest[whole].leading_zeros() >= bits % 8)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitmentCore<'a> {
    pub context: TrainingContext,
    pub rules: Hash,
    pub pool: Hash,
    pub author: Hash,
    pub payer: Hash,
    pub hidden: Hash,
    pub bounty: Option<Hash>,
    pub expected: Option<Hash>,
    /// Complete canonical version-2 Declaration bytes.
    pub declaration: &'a [u8],
    pub fee: u128,
    pub stamp: u64,
}

impl<'a> CommitmentCore<'a> {
    /// Decode the consensus core, leaving the author and sponsor proofs
    /// unread. The 04 decoder must consume exactly one declaration.
    pub fn decode_prefix<E: From<Error>>(
        reader: &mut Reader<'a>,
        decode_declaration: impl FnOnce(&mut Reader<'a>) -> Result<(), E>,
    ) -> Result<Self, E> {
        Self::decode_prefix_for(reader, TrainingVersion::Prepared, decode_declaration)
    }

    pub fn decode_prefix_for<E: From<Error>>(
        reader: &mut Reader<'a>,
        version: TrainingVersion,
        decode_declaration: impl FnOnce(&mut Reader<'a>) -> Result<(), E>,
    ) -> Result<Self, E> {
        let context = decode_context_for(reader, version)?;
        let rules = Hash::decode(reader)?;
        let pool = Hash::decode(reader)?;
        let author = Hash::decode(reader)?;
        let payer = Hash::decode(reader)?;
        let hidden = Hash::decode(reader)?;
        let bounty = Option::decode(reader)?;
        let expected = Option::decode(reader)?;
        let remaining = reader.remaining_bytes();
        decode_declaration(reader)?;
        let declaration = &remaining[..remaining.len() - reader.remaining()];
        Ok(Self {
            context,
            rules,
            pool,
            author,
            payer,
            hidden,
            bounty,
            expected,
            declaration,
            fee: u128::decode(reader)?,
            stamp: u64::decode(reader)?,
        })
    }

    pub fn wire(self) -> Vec<u8> {
        self.wire_for(TrainingVersion::Prepared)
    }

    pub fn wire_for(self, version: TrainingVersion) -> Vec<u8> {
        let mut wire = Vec::new();
        encode_context(self.context, version, &mut wire);
        for id in [self.rules, self.pool, self.author, self.payer, self.hidden] {
            id.encode(&mut wire);
        }
        self.bounty.encode(&mut wire);
        self.expected.encode(&mut wire);
        wire.extend(self.declaration);
        self.fee.encode(&mut wire);
        self.stamp.encode(&mut wire);
        wire
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RegistrationCandidate<'a> {
    /// Complete strictly decoded, canonical record, including proofs.
    pub signed: &'a [u8],
    pub core: CommitmentCore<'a>,
    pub uses: u128,
    pub structural: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct RegistrationStart {
    pub context: TrainingContext,
    pub heights: TrialHeights,
    pub frozen: Exponents,
}

pub fn check_registration_groups(
    params: RegistrationParameters,
    height: u64,
    starts: &BTreeMap<u64, RegistrationStart>,
    body: &[RegistrationCandidate<'_>],
) -> Result<(), AdmissionError> {
    check_registration_groups_for(params, height, starts, body, TrainingVersion::Prepared)
}

pub fn check_registration_groups_for(
    params: RegistrationParameters,
    height: u64,
    starts: &BTreeMap<u64, RegistrationStart>,
    body: &[RegistrationCandidate<'_>],
    version: TrainingVersion,
) -> Result<(), AdmissionError> {
    check_groups(
        params,
        height,
        starts,
        body.iter()
            .map(|entry| (entry.signed, entry.core.context.start)),
        version.wire_version(),
    )
}

fn check_groups<'a>(
    params: RegistrationParameters,
    height: u64,
    starts: &BTreeMap<u64, RegistrationStart>,
    body: impl IntoIterator<Item = (&'a [u8], u64)>,
    wire_version: u16,
) -> Result<(), AdmissionError> {
    let mut groups = BTreeMap::<_, (u64, u128)>::new();
    let mut previous = None;
    for (signed, start) in body {
        if previous.is_some_and(|last| last >= signed) {
            return Err(AdmissionError::Order);
        }
        previous = Some(signed);
        let start = starts
            .get(&start)
            .filter(|start| start.heights.registers(height))
            .ok_or(AdmissionError::Framing)?;
        let bytes = signed.len() as u128;
        if !ScaledLimit::new(params.record_bytes, start.frozen.registration).allows(bytes) {
            return Err(AdmissionError::Bounds);
        }
        if !signed.starts_with(&wire_version.to_le_bytes()) {
            return Err(AdmissionError::Framing);
        }
        let (count, size) = groups.entry(start.heights.start).or_default();
        *count = count.checked_add(1).ok_or(AdmissionError::Arithmetic)?;
        *size = size.checked_add(bytes).ok_or(AdmissionError::Arithmetic)?;
        let group_size = size
            .checked_add(u128::from(count.ilog2() / 7 + 1))
            .ok_or(AdmissionError::Arithmetic)?;
        if !ScaledLimit::new(params.registrations, start.frozen.registration)
            .allows(u128::from(*count))
            || !ScaledLimit::new(params.group_bytes, start.frozen.registration).allows(group_size)
        {
            return Err(AdmissionError::Bounds);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration {
    pub id: Hash,
    pub core_id: Hash,
    pub author: Hash,
    pub payer: Hash,
    pub hidden: Hash,
    pub expected: Option<Hash>,
    pub start: u64,
    pub landing: u64,
    pub height: u64,
    pub fee: u128,
    pub uses: u128,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveRegistrations {
    records: BTreeMap<Hash, Registration>,
    authors: BTreeSet<Hash>,
    by_deadline: BTreeSet<(u64, Hash)>,
}

impl LiveRegistrations {
    pub fn capacity_bytes(&self) -> u128 {
        (self.records.len() * (size_of::<(Hash, Registration)>() + 24)
            + self.authors.len() * 56
            + self.by_deadline.len() * 64) as u128
    }

    pub fn get(&self, id: &Hash) -> Option<&Registration> {
        self.records.get(id)
    }

    pub fn occupies(&self, author: &Hash) -> bool {
        self.authors.contains(author)
    }

    /// End the due trial after settlement, or all trials at a scheduled
    /// transition. Return forfeits for bookkeeping, with no ledger credit.
    pub fn finish_height(
        &mut self,
        height: u64,
        transition: bool,
        accepted: &BTreeSet<Hash>,
    ) -> Vec<Hash> {
        let mut forfeits = Vec::new();
        while let Some(&(due, id)) = self.by_deadline.first() {
            if !transition && due > height {
                break;
            }
            self.by_deadline.pop_first();
            let entry = self.records.remove(&id).expect("live registration index");
            self.authors.remove(&entry.author);
            if !accepted.contains(&id) {
                forfeits.push(id);
            }
        }
        forfeits
    }
}

/// A branch-local private ledger view. Recheck actual authority, spendable
/// and session capacity after each preceding burn. Post the exact burn and
/// positive ring debit atomically on true. False must leave the view intact.
pub trait RegistrationLedger: Clone {
    fn try_burn(
        &mut self,
        candidate: &RegistrationCandidate<'_>,
        fee: u128,
    ) -> Result<bool, AdmissionError>;
}

#[derive(Clone, Debug)]
pub struct Enrollment<L> {
    pub live: LiveRegistrations,
    pub ledger: L,
    pub registered: Vec<Registration>,
    pub burned: u128,
}

pub struct EnrollmentContext<'a> {
    pub height: u64,
    pub last_transition: u64,
    pub starts: &'a BTreeMap<u64, RegistrationStart>,
}

/// Run independently against checked opening snapshots first, then use a
/// private copy of the actual ledger in body order. Keep the parent index
/// for rollback.
pub fn enroll_block<L: RegistrationLedger>(
    params: RegistrationParameters,
    context: EnrollmentContext<'_>,
    body: &[RegistrationCandidate<'_>],
    parent: &LiveRegistrations,
    ledger: &L,
    preflight: impl FnMut(
        &RegistrationCandidate<'_>,
        &RegistrationStart,
    ) -> Result<bool, AdmissionError>,
) -> Result<Enrollment<L>, AdmissionError> {
    enroll_block_for(
        params,
        context,
        body,
        parent,
        ledger,
        TrainingVersion::Prepared,
        preflight,
    )
}

pub fn enroll_block_for<L: RegistrationLedger>(
    params: RegistrationParameters,
    context: EnrollmentContext<'_>,
    body: &[RegistrationCandidate<'_>],
    parent: &LiveRegistrations,
    ledger: &L,
    version: TrainingVersion,
    mut preflight: impl FnMut(
        &RegistrationCandidate<'_>,
        &RegistrationStart,
    ) -> Result<bool, AdmissionError>,
) -> Result<Enrollment<L>, AdmissionError> {
    if context.height <= context.last_transition && !body.is_empty() {
        return Err(AdmissionError::Framing);
    }
    check_registration_groups_for(params, context.height, context.starts, body, version)?;
    let mut eligible = Vec::new();
    for candidate in body {
        let start = &context.starts[&candidate.core.context.start];
        if candidate.core.context != start.context || start.context.net.0 == 0 {
            continue;
        }
        let core = candidate.core.wire_for(version);
        if !candidate.signed.starts_with(&core) || candidate.signed.len() == core.len() {
            return Err(AdmissionError::Framing);
        }
        let (fee, bits) = params.terms(start.context, candidate.uses, candidate.structural)?;
        if candidate.core.fee == fee && stamp_passes(&core, bits) && preflight(candidate, start)? {
            eligible.push((candidate, start, h(HashContext::CommitCore, &core)));
        }
    }

    let mut result = Enrollment {
        live: parent.clone(),
        ledger: ledger.clone(),
        registered: Vec::new(),
        burned: 0,
    };
    for (candidate, start, core_id) in eligible {
        let core = candidate.core;
        let id = h(HashContext::Commit, candidate.signed);
        if result.live.occupies(&core.author)
            || result.live.records.contains_key(&id)
            || !result.ledger.try_burn(candidate, core.fee)?
        {
            continue;
        }
        let entry = Registration {
            id,
            core_id,
            author: core.author,
            payer: core.payer,
            hidden: core.hidden,
            expected: core.expected,
            start: start.heights.start,
            landing: start.heights.landing,
            height: context.height,
            fee: core.fee,
            uses: candidate.uses,
        };
        result.burned = result
            .burned
            .checked_add(core.fee)
            .ok_or(AdmissionError::Arithmetic)?;
        result.live.records.insert(id, entry);
        result.live.authors.insert(core.author);
        result.live.by_deadline.insert((entry.landing, id));
        result.registered.push(entry);
    }
    Ok(result)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResourceCharge {
    pub cells: u128,
    pub source_cells: u128,
    pub structural_cells: u128,
    pub rank: u128,
    pub operations: u128,
    pub uses: u128,
    pub declaration_bytes: u128,
    pub values: u128,
    pub positions: u128,
    pub chunk_bytes: u128,
    pub products: u128,
    pub payload_bytes: u128,
    pub work: u128,
}

impl ResourceCharge {
    pub fn combine(self, next: Self, limits: Self) -> Result<Self, AdmissionError> {
        let add = |a: u128, b, max| {
            a.checked_add(b)
                .filter(|&sum| sum <= max)
                .ok_or(AdmissionError::Bounds)
        };
        Ok(Self {
            cells: add(self.cells, next.cells, limits.cells)?,
            source_cells: add(
                0,
                self.source_cells.max(next.source_cells),
                limits.source_cells,
            )?,
            structural_cells: add(
                self.structural_cells,
                next.structural_cells,
                limits.structural_cells,
            )?,
            rank: add(0, self.rank.max(next.rank), limits.rank)?,
            operations: add(self.operations, next.operations, limits.operations)?,
            uses: add(self.uses, next.uses, limits.uses)?,
            declaration_bytes: add(
                self.declaration_bytes,
                next.declaration_bytes,
                limits.declaration_bytes,
            )?,
            values: add(self.values, next.values, limits.values)?,
            positions: add(self.positions, next.positions, limits.positions)?,
            chunk_bytes: add(self.chunk_bytes, next.chunk_bytes, limits.chunk_bytes)?,
            products: add(self.products, next.products, limits.products)?,
            payload_bytes: add(self.payload_bytes, next.payload_bytes, limits.payload_bytes)?,
            work: add(self.work, next.work, limits.work)?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EditResourceUnits {
    pub cells: u128,
    pub structural_cells: u128,
    pub rank: u128,
    pub operations: u128,
    pub uses: u128,
    pub declaration_bytes: u128,
}

impl Default for EditResourceUnits {
    fn default() -> Self {
        Self {
            cells: 1 << 30,
            structural_cells: 1 << 31,
            rank: 64,
            operations: 65_536,
            uses: 131_072,
            declaration_bytes: 8 << 20,
        }
    }
}

impl EditResourceUnits {
    pub fn limits(
        self,
        capacity: CapacityParameters,
        effective: Exponents,
        work: u128,
    ) -> ResourceCharge {
        let data = |n| ScaledLimit::new(n, effective.data).charge_limit();
        let registration = |n| ScaledLimit::new(n, effective.registration).charge_limit();
        let chunks = capacity.chunk_limits(effective);
        // Divide the exact scaled payload coefficient before clamping to
        // the size of a checked charge.
        let values = if effective.data >= 2 {
            ScaledLimit::new(capacity.payload_unit, effective.data - 2).charge_limit()
        } else {
            capacity.payload_unit >> (2 - effective.data)
        };
        ResourceCharge {
            cells: data(self.cells),
            source_cells: data(self.cells),
            structural_cells: data(self.structural_cells),
            rank: data(self.rank).min(u128::from(u32::MAX)),
            operations: registration(self.operations),
            uses: registration(self.uses),
            declaration_bytes: registration(self.declaration_bytes),
            values,
            positions: chunks.positions,
            chunk_bytes: chunks.bytes,
            products: capacity.product_limit(effective).charge_limit(),
            payload_bytes: data(capacity.payload_unit),
            work,
        }
    }
}

/// For settlement step 3 and the authenticated filing prefix, independently
/// verify each listed opening and derive its checked 04 and 06 charges. Work
/// must include the baseline in the first charge and one next panel and
/// position costs in each charge. The callbacks never run for an omitted
/// registration. The whole prefix must pass before any scorer runs.
pub struct LandingContext {
    pub height: u64,
    pub start: RegistrationStart,
    pub seed: Hash,
    pub parent_model: Hash,
    pub last_structure: u64,
    pub slots: u64,
    pub limits: ResourceCharge,
    pub through: Option<usize>,
}

pub fn admit_prefix<T>(
    params: RegistrationParameters,
    context: &LandingContext,
    live: &LiveRegistrations,
    accepted: &[Hash],
    check: impl FnMut(&Registration, usize) -> Result<(T, ResourceCharge), AdmissionError>,
    conflicts: impl FnMut(&T, &T) -> bool,
) -> Result<Vec<T>, AdmissionError> {
    admit_prefix_for(
        params,
        context,
        live,
        accepted,
        TrainingVersion::Prepared,
        check,
        conflicts,
    )
}

pub fn admit_prefix_for<T>(
    params: RegistrationParameters,
    context: &LandingContext,
    live: &LiveRegistrations,
    accepted: &[Hash],
    version: TrainingVersion,
    check: impl FnMut(&Registration, usize) -> Result<(T, ResourceCharge), AdmissionError>,
    conflicts: impl FnMut(&T, &T) -> bool,
) -> Result<Vec<T>, AdmissionError> {
    admit_ordered(
        params,
        context,
        live,
        accepted,
        |entry| registration_order_for(context.start.context, context.seed, entry.core_id, version),
        check,
        conflicts,
    )
}

/// [`admit_prefix_for`] for Commitment 8 records of the founding profile,
/// ordered by the version 8 registration-order tuple.
pub fn admit_pledged_prefix<T>(
    params: RegistrationParameters,
    context: &LandingContext,
    live: &LiveRegistrations,
    accepted: &[Hash],
    check: impl FnMut(&Registration, usize) -> Result<(T, ResourceCharge), AdmissionError>,
    conflicts: impl FnMut(&T, &T) -> bool,
) -> Result<Vec<T>, AdmissionError> {
    admit_ordered(
        params,
        context,
        live,
        accepted,
        |entry| {
            crate::trials::pledged_registration_order(
                context.start.context,
                context.seed,
                entry.core_id,
            )
        },
        check,
        conflicts,
    )
}

fn admit_ordered<T>(
    params: RegistrationParameters,
    context: &LandingContext,
    live: &LiveRegistrations,
    accepted: &[Hash],
    order: impl Fn(&Registration) -> Hash,
    mut check: impl FnMut(&Registration, usize) -> Result<(T, ResourceCharge), AdmissionError>,
    mut conflicts: impl FnMut(&T, &T) -> bool,
) -> Result<Vec<T>, AdmissionError> {
    if context.height != context.start.heights.landing {
        return Err(TrialError::Schedule.into());
    }
    let frozen = context.start.frozen.registration;
    let count = accepted.len() as u128;
    if count > u128::from(context.slots) || !ScaledLimit::new(params.winners, frozen).allows(count)
    {
        return Err(AdmissionError::Bounds);
    }
    let mut authors = BTreeSet::new();
    let mut previous = None;
    let mut cumulative = ResourceCharge::default();
    let mut checked = Vec::new();
    let prefix = match context.through {
        Some(through) if through > 0 => accepted.get(..through).ok_or(AdmissionError::Bounds)?,
        Some(_) => return Err(AdmissionError::Bounds),
        None => accepted,
    };
    for (position, id) in prefix.iter().enumerate() {
        let entry = live
            .get(id)
            .filter(|entry| entry.start == context.start.heights.start)
            .ok_or(AdmissionError::Ineligible)?;
        check_parent_landing(
            context.start.heights,
            position,
            context.parent_model,
            context.last_structure,
            entry.expected,
        )?;
        let priority = (entry.height, order(entry), entry.core_id);
        if previous.is_some_and(|last| last >= priority) {
            return Err(AdmissionError::Order);
        }
        previous = Some(priority);
        if !authors.insert(entry.author) {
            return Err(AdmissionError::Conflict);
        }
        let (edit, charge) = check(entry, position)?;
        if checked.iter().any(|other| conflicts(other, &edit)) {
            return Err(AdmissionError::Conflict);
        }
        cumulative = cumulative.combine(charge, context.limits)?;
        checked.push(edit);
    }
    Ok(checked)
}

/// Some improvement requires a nonempty selected list and its exact root.
pub fn registration_root(accepted: &[Hash]) -> Option<Hash> {
    (!accepted.is_empty()).then(|| merkle_root_iter(accepted))
}

pub fn check_registration_root(
    accepted: &[Hash],
    claimed: Option<Hash>,
) -> Result<(), AdmissionError> {
    if registration_root(accepted) != claimed {
        return Err(AdmissionError::Root);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagingUsage {
    pub bytes: u128,
    pub objects: u128,
    pub parts: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MigrationOutcome {
    pub worst_panel: u128,
    pub service: u128,
    pub shortest_field: u128,
    pub framing_fits: bool,
    pub effective: Exponents,
    pub budget: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MigrationPreflight {
    /// Verified complete staging closure, including the candidate inventory.
    pub staging: Option<StagingUsage>,
    pub staging_limits: StagingUsage,
    /// |D| + Cfg and old plus new D bytes, without an EditPayload.
    pub positions: u128,
    pub field_bytes: u128,
    /// Worst pair at posting, prescribed pair at activation.
    pub pair: [u128; 2],
    /// Loss followed by success with their applicable live ceilings.
    pub outcomes: [MigrationOutcome; 2],
    pub historical_service: u128,
    pub unbonded_work: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MigrationCharge {
    pub work: u128,
    pub reserves: [u128; 2],
}

pub fn check_migration(
    capacity: CapacityParameters,
    checks: MigrationPreflight,
) -> Result<MigrationCharge, AdmissionError> {
    use crate::capacity::{forward_reserve, work_charge};

    let stage = checks.staging.ok_or(TrialError::Pending)?;
    if stage.bytes > checks.staging_limits.bytes
        || stage.objects > checks.staging_limits.objects
        || stage.parts > checks.staging_limits.parts
    {
        return Err(AdmissionError::Bounds);
    }
    let one = capacity.chunk_limits(Exponents::default());
    if checks.positions > one.positions
        || checks.field_bytes > one.bytes
        || checks.pair.contains(&0)
    {
        return Err(AdmissionError::Bounds);
    }
    let work =
        work_charge(&checks.pair, checks.positions).map_err(|_| AdmissionError::Arithmetic)?;
    if work > checks.unbonded_work {
        return Err(AdmissionError::Bounds);
    }
    let mut reserves = [0; 2];
    for (outcome, reserve) in checks.outcomes.into_iter().zip(&mut reserves) {
        let limits = capacity.chunk_limits(outcome.effective);
        let bytes = outcome
            .shortest_field
            .checked_mul(2)
            .and_then(|bytes| checks.field_bytes.checked_add(bytes))
            .ok_or(AdmissionError::Arithmetic)?;
        if outcome.worst_panel == 0
            || outcome.shortest_field == 0
            || !outcome.framing_fits
            || checks.positions >= limits.positions
            || bytes > limits.bytes
            || !ScaledLimit::new(capacity.payload_unit, outcome.effective.data).allows(76)
        {
            return Err(AdmissionError::Bounds);
        }
        let forward = forward_reserve(
            outcome.worst_panel,
            checks.historical_service,
            outcome.service,
        )
        .map_err(|_| AdmissionError::Arithmetic)?;
        *reserve = work
            .checked_add(forward)
            .ok_or(AdmissionError::Arithmetic)?;
        if *reserve > outcome.budget {
            return Err(AdmissionError::Bounds);
        }
    }
    Ok(MigrationCharge { work, reserves })
}

pub fn check_regular_one_unit(
    units: EditResourceUnits,
    capacity: CapacityParameters,
    unbonded_work: u128,
    charge: ResourceCharge,
    framing_and_forward_fit: bool,
) -> Result<(), AdmissionError> {
    if !framing_and_forward_fit {
        return Err(AdmissionError::Bounds);
    }
    ResourceCharge::default().combine(
        charge,
        units.limits(capacity, Exponents::default(), unbonded_work),
    )?;
    Ok(())
}

/// One Commitment 8 registration under the safety profile.
#[derive(Clone, Copy, Debug)]
pub struct PledgedCandidate<'a> {
    /// Complete strictly decoded, canonical record, including all three
    /// authority slots.
    pub signed: &'a [u8],
    pub core: crate::PledgedCore<'a>,
    pub uses: u128,
    pub structural: bool,
}

/// The author pledge held in space 29 from enrollment until its return.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pledge {
    pub commit: Hash,
    pub author: Hash,
    /// The assigned landing height b, or H once accepted there.
    pub b: u64,
    pub principal: u128,
    pub landed: bool,
}

impl Pledge {
    /// The single return event 6: b+1 while unlanded, H+W+1 once accepted.
    pub fn return_height(self, review_blocks: u64) -> Result<u64, AdmissionError> {
        let delay = if self.landed {
            review_blocks.checked_add(1)
        } else {
            Some(1)
        };
        delay
            .and_then(|delay| self.b.checked_add(delay))
            .ok_or(AdmissionError::Arithmetic)
    }

    /// Accept the edit at its assigned landing. Move the same return,
    /// never creating a second claim on the principal.
    pub fn land(self, height: u64) -> Result<Self, AdmissionError> {
        if self.landed || height != self.b {
            return Err(AdmissionError::Ineligible);
        }
        Ok(Self {
            landed: true,
            ..self
        })
    }
}

/// A branch-local view for pledged enrollment. Recheck every signed term,
/// the author, payer and pledge authorities, the author's spendable
/// principal plus any self-paid fee, a distinct payer's fee and session
/// capacity after each preceding enrollment. On true post the fee burn,
/// the authorized fee-ring debit and the principal debit to the pledge
/// atomically. False must leave the view intact.
pub trait PledgeLedger: Clone {
    fn try_pledge(
        &mut self,
        candidate: &PledgedCandidate<'_>,
        fee: u128,
        pledge: &Pledge,
    ) -> Result<bool, AdmissionError>;
}

#[derive(Clone, Debug)]
pub struct PledgedEnrollment<L> {
    pub live: LiveRegistrations,
    pub ledger: L,
    pub registered: Vec<(Registration, Pledge)>,
    pub burned: u128,
    pub pledged: u128,
}

/// Enroll Commitment 8 records. Framing and group limits invalidate the
/// block. Every semantic miss, including a deposit other than the author
/// pledge, a repair without a prediction or with a bounty, or insufficient
/// principal, skips the record atomically before it takes the author's turn
/// or any funds. The preflight callback checks the common start snapshot
/// after due events.
pub fn enroll_pledged_block<L: PledgeLedger>(
    params: RegistrationParameters,
    author_pledge: u128,
    context: EnrollmentContext<'_>,
    body: &[PledgedCandidate<'_>],
    parent: &LiveRegistrations,
    ledger: &L,
    mut preflight: impl FnMut(&PledgedCandidate<'_>, &RegistrationStart) -> Result<bool, AdmissionError>,
) -> Result<PledgedEnrollment<L>, AdmissionError> {
    if context.height <= context.last_transition && !body.is_empty() {
        return Err(AdmissionError::Framing);
    }
    check_groups(
        params,
        context.height,
        context.starts,
        body.iter()
            .map(|entry| (entry.signed, entry.core.context.start)),
        crate::PLEDGED_VERSION,
    )?;
    let mut eligible = Vec::new();
    for candidate in body {
        let start = &context.starts[&candidate.core.context.start];
        if candidate.core.context != start.context || start.context.net.0 == 0 {
            continue;
        }
        let core = candidate.core.wire();
        if !candidate.signed.starts_with(&core) || candidate.signed.len() == core.len() {
            return Err(AdmissionError::Framing);
        }
        // The pledge returns at b+1 unless accepted, then at b+W+1.
        start
            .heights
            .landing
            .checked_add(1)
            .ok_or(AdmissionError::Arithmetic)?;
        let (fee, bits) = params.terms(start.context, candidate.uses, candidate.structural)?;
        // A repair signs its predicted parent and no bounty at registration.
        let repair_terms = !candidate.core.repair_only
            || (candidate.core.expected.is_some() && candidate.core.bounty.is_none());
        if candidate.core.fee == fee
            && candidate.core.deposit == author_pledge
            && repair_terms
            && stamp_passes(&core, bits)
            && preflight(candidate, start)?
        {
            eligible.push((candidate, start, h(HashContext::CommitCore, &core)));
        }
    }

    let mut result = PledgedEnrollment {
        live: parent.clone(),
        ledger: ledger.clone(),
        registered: Vec::new(),
        burned: 0,
        pledged: 0,
    };
    for (candidate, start, core_id) in eligible {
        let core = candidate.core;
        let id = h(HashContext::Commit, candidate.signed);
        let pledge = Pledge {
            commit: id,
            author: core.author,
            b: start.heights.landing,
            principal: core.deposit,
            landed: false,
        };
        if result.live.occupies(&core.author)
            || result.live.records.contains_key(&id)
            || !result.ledger.try_pledge(candidate, core.fee, &pledge)?
        {
            continue;
        }
        let entry = Registration {
            id,
            core_id,
            author: core.author,
            payer: core.payer,
            hidden: core.hidden,
            expected: core.expected,
            start: start.heights.start,
            landing: start.heights.landing,
            height: context.height,
            fee: core.fee,
            uses: candidate.uses,
        };
        result.burned = result
            .burned
            .checked_add(core.fee)
            .ok_or(AdmissionError::Arithmetic)?;
        result.pledged = result
            .pledged
            .checked_add(core.deposit)
            .ok_or(AdmissionError::Arithmetic)?;
        result.live.records.insert(id, entry);
        result.live.authors.insert(core.author);
        result.live.by_deadline.insert((entry.landing, id));
        result.registered.push((entry, pledge));
    }
    Ok(result)
}

/// At most four 58 and one 59 per block, counting attempts including reverts.
pub const SAFETY_COMMITS_PER_BLOCK: u64 = 4;
pub const SAFETY_OPENS_PER_BLOCK: u64 = 1;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SafetyAttempts {
    pub commits: u64,
    pub opens: u64,
}

impl SafetyAttempts {
    /// Count one included Tx by its action tags. An excess is invalid inclusion.
    pub fn include(self, tags: &[u8]) -> Result<Self, AdmissionError> {
        let (commits, opens) = match tags {
            [58] => (self.commits + 1, self.opens),
            [59] => (self.commits, self.opens + 1),
            _ if tags.iter().any(|tag| matches!(tag, 58 | 59)) => {
                return Err(AdmissionError::Framing);
            }
            _ => return Ok(self),
        };
        if commits > SAFETY_COMMITS_PER_BLOCK || opens > SAFETY_OPENS_PER_BLOCK {
            return Err(AdmissionError::Bounds);
        }
        Ok(Self { commits, opens })
    }
}

/// The inclusion order key of one SignedTx under the safety profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyTx<'a> {
    pub tags: &'a [u8],
    pub sender: Hash,
    pub lane: u16,
    pub nonce: u64,
    pub id: Hash,
}

/// Preserve any first 55 and require all remaining Tx strictly sorted by
/// sender bytes, numeric lane, numeric nonce and raw Tx ID. Tx IDs are
/// unique. Return the safety attempt counts of the block.
pub fn check_safety_body(txs: &[BodyTx<'_>]) -> Result<SafetyAttempts, AdmissionError> {
    let mut attempts = SafetyAttempts::default();
    let mut ids = BTreeSet::new();
    let mut previous = None;
    for (i, tx) in txs.iter().enumerate() {
        if !ids.insert(tx.id) {
            return Err(AdmissionError::Conflict);
        }
        attempts = attempts.include(tx.tags)?;
        if i == 0 && tx.tags == [55] {
            continue;
        }
        let key = (tx.sender, tx.lane, tx.nonce, tx.id);
        if previous.is_some_and(|last| last >= key) {
            return Err(AdmissionError::Order);
        }
        previous = Some(key);
    }
    Ok(attempts)
}
