//! An in-memory branch of settled blocks. A staged header carries no weight.

mod choice;
#[cfg(test)]
#[path = "log/header_framing.rs"]
mod header_framing;

use std::collections::BTreeSet;
use std::sync::Arc;

pub use choice::{Conflict, Switch};

use nacre_codec::{Error, Hash};
use nacre_rules::Genesis;
use nacre_rules::{
    admission::RegistrationStart,
    capacity::{Exponents, WireLimits},
    outcome::Schedule,
    trials::TrainingContext,
};

use crate::clock::checked_target;
use crate::work::{
    WORK_UNAVAILABLE, preparation_height, prepare_work, prepare_work_keys, prepared_key_height,
    work_key_height,
};
use crate::{
    ARITHMETIC, BlockHeader, BlockVersion, ComparisonShape, DelayProof, DrawInput, HeaderEnvelope,
    OrderParameters, SeedInput, TrialHeights, median_time, narrow, next_work,
};

/// Resolved by the 10 rule and split verifier, independently of the header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveRules {
    pub fork: u32,
    pub rules: Hash,
    pub parameters: OrderParameters,
    pub pool: Hash,
    pub guards: Hash,
}

/// A candidate for fetching. Keep this outside the checked branch while any
/// body, payload or other required verification input is still pending.
#[derive(Clone, Debug)]
pub struct StagedHeader {
    envelope: Arc<HeaderEnvelope>,
    shape: ComparisonShape,
    id: Hash,
    transition: Option<ActiveRules>,
}

impl StagedHeader {
    pub fn header(&self) -> &BlockHeader {
        self.envelope.fields()
    }

    pub fn envelope(&self) -> &HeaderEnvelope {
        &self.envelope
    }

    pub fn id(&self) -> Hash {
        self.id
    }

    pub fn version(&self) -> BlockVersion {
        self.envelope.version()
    }

    /// The shape claimed by the header, subject to independent body replay.
    pub fn comparison_shape(&self) -> ComparisonShape {
        self.shape
    }
}

/// Work checked against the exact predecessor and immutable header before activation.
pub(crate) struct CheckedWork<'a> {
    order: &'a BlockHistory,
    header: &'a BlockHeader,
}

impl CheckedWork<'_> {
    pub(crate) fn stage(self, transition: Option<ActiveRules>) -> Result<StagedHeader, Error> {
        let Self { order, header } = self;
        if let Some(active) = &transition {
            order.check_transition_work_rules(active)?;
        }
        let version = BlockVersion::Prepared;
        let (id, shape) =
            order.check_mined_fields(header, version, transition.as_ref(), None, true)?;
        order.stage_checked(
            HeaderEnvelope::new(version, header.clone()),
            id,
            shape,
            transition,
        )
    }
}

/// The order-related fields of a decoded Improvement. The body verifier
/// independently checks the view, draw, registration root and edits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrialProof {
    pub anchor: Hash,
    pub start: u64,
    pub trial: u64,
    pub draw_height: u64,
    pub draw_block: Hash,
    pub seed: Hash,
    pub delay: DelayProof,
}

/// Return one of these only after successful replay of the exact committed
/// bytes and availability of every dependency. Include one gain per edit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckedBody {
    Ordinary,
    Improvement {
        trial: TrialProof,
        gains: Vec<u64>,
    },
    /// Any scheduled transition, including a failed or rejected one.
    Transition,
    /// A founding standalone repair: the trial's sole landing with zero
    /// gain and one comparison (16 Edit and repair acceptance).
    Repair {
        trial: TrialProof,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Trial {
    pub heights: TrialHeights,
    /// ID of the ancestor at a−1, including on retries.
    pub anchor: Hash,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckedBlock {
    // Branch clones share the immutable header (including its authority).
    envelope: Arc<HeaderEnvelope>,
    id: Hash,
    chainwork: u128,
    accepted_edits: u128,
    active: ActiveRules,
    // Last improvement or scheduled transition through this block.
    r: u64,
    last_transition: u64,
    pub(crate) next_capacity: Exponents,
}

impl CheckedBlock {
    pub fn header(&self) -> &BlockHeader {
        self.envelope.fields()
    }

    pub fn envelope(&self) -> &HeaderEnvelope {
        &self.envelope
    }

    pub fn id(&self) -> Hash {
        self.id
    }

    pub fn version(&self) -> BlockVersion {
        self.envelope.version()
    }

    pub fn chainwork(&self) -> u128 {
        self.chainwork
    }

    pub(crate) fn parameters(&self) -> &OrderParameters {
        &self.active.parameters
    }

    pub(crate) fn active_rules(&self) -> &ActiveRules {
        &self.active
    }

    pub(crate) fn scheduled_transition(&self) -> bool {
        self.last_transition == self.header().height
    }
}

/// A checked prefix starting at an authenticated genesis. Clone and truncate
/// to build a competing branch, or check a history independently from genesis.
/// Select among complete candidates before advancing the local checkpoint.
#[derive(Clone, Debug)]
pub struct BlockHistory {
    pub(crate) splits: Arc<[crate::Rejection]>,
    network: u32,
    genesis: Hash,
    genesis_model: Hash,
    genesis_rules: ActiveRules,
    entries: Vec<CheckedBlock>,
    // Both sequences include genesis at index zero. Only L skips payment blocks.
    times: Vec<u64>,
    successes: Vec<u64>,
    pinned: u64,
    conflict: Option<Conflict>,
    // Proven faults survive rollback and exclude stale candidates on re-selection.
    excluded: BTreeSet<(u64, Hash)>,
    #[cfg(test)]
    _clone_probe: CloneProbe,
}

#[cfg(test)]
std::thread_local! {
    pub(crate) static HISTORY_CLONES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
#[derive(Debug)]
struct CloneProbe;

#[cfg(test)]
impl Clone for CloneProbe {
    fn clone(&self) -> Self {
        HISTORY_CLONES.with(|count| count.set(count.get() + 1));
        Self
    }
}

impl BlockHistory {
    pub fn new(genesis: &Genesis, table: &OrderParameters) -> Result<Self, Error> {
        // A genesis starts prepared, or founding under the founding profile.
        let version = BlockVersion::for_parameters(table);
        if version != BlockVersion::Founding {
            BlockVersion::Prepared.check(version)?;
        }
        if genesis.parameters != table.hash() {
            return Err(Error::InvalidValue("genesis parameters"));
        }
        Ok(Self {
            splits: Arc::default(),
            network: genesis.network.id(),
            genesis: genesis.hash(),
            genesis_model: genesis.zero_model,
            genesis_rules: ActiveRules {
                fork: 0,
                rules: genesis.rules,
                parameters: table.clone(),
                pool: genesis.pool,
                guards: genesis.guards,
            },
            entries: Vec::new(),
            times: vec![genesis.time_ms],
            successes: vec![0],
            pinned: 0,
            conflict: None,
            excluded: BTreeSet::new(),
            #[cfg(test)]
            _clone_probe: CloneProbe,
        })
    }

    pub(crate) fn capacity_bytes(&self, seen: &mut impl nacre_codec::SeenAddresses) -> u128 {
        (self.entries.capacity() * size_of::<CheckedBlock>()
            + (self.times.capacity() + self.successes.capacity()) * size_of::<u64>()
            + self.excluded.len() * 64) as u128
            + self
                .entries
                .iter()
                .filter(|block| seen.insert(Arc::as_ptr(&block.envelope) as usize))
                .map(|block| {
                    size_of::<HeaderEnvelope>() as u128
                        + block
                            .header()
                            .score_auth
                            .as_ref()
                            .map_or(0, |p| p.as_slice().len() as u128)
                })
                .sum::<u128>()
    }

    pub(crate) fn clone_capacity_bytes(&self) -> u128 {
        (self.entries.len() * size_of::<CheckedBlock>()
            + (self.times.len() + self.successes.len()) * size_of::<u64>()
            + self.excluded.len() * 2 * size_of::<(u64, Hash)>()) as u128
    }

    pub(crate) fn buffers_capacity_bytes(&self) -> u128 {
        (self.entries.capacity() * size_of::<CheckedBlock>()
            + (self.times.capacity() + self.successes.capacity()) * size_of::<u64>()
            + self.excluded.len() * 2 * size_of::<(u64, Hash)>()) as u128
    }

    pub(crate) fn append_capacity_bytes(&self, success: bool) -> u128 {
        fn growth<T>(items: &Vec<T>) -> u128 {
            if items.len() == items.capacity() {
                2 * items.capacity().max(4) as u128 * size_of::<T>() as u128
            } else {
                0
            }
        }
        growth(&self.entries)
            + growth(&self.times)
            + if success { growth(&self.successes) } else { 0 }
    }

    pub fn network(&self) -> u32 {
        self.network
    }

    pub fn genesis_id(&self) -> Hash {
        self.genesis
    }

    pub fn active(&self) -> &ActiveRules {
        self.active_at(self.height())
    }

    fn active_at(&self, height: u64) -> &ActiveRules {
        self.block(height)
            .map_or(&self.genesis_rules, |b| &b.active)
    }

    pub fn height(&self) -> u64 {
        self.entries.len() as u64
    }

    fn child_height(&self) -> Result<u64, Error> {
        self.height().checked_add(1).ok_or(ARITHMETIC)
    }

    pub fn tip_id(&self) -> Hash {
        self.entries.last().map_or(self.genesis, CheckedBlock::id)
    }

    pub fn chainwork(&self) -> u128 {
        self.entries.last().map_or(0, CheckedBlock::chainwork)
    }

    /// Cumulative installed edits through a checked height, including repairs.
    pub(crate) fn accepted_edits(&self, height: u64) -> Option<u128> {
        if height == 0 {
            Some(0)
        } else {
            self.block(height).map(|block| block.accepted_edits)
        }
    }

    pub fn block(&self, height: u64) -> Option<&CheckedBlock> {
        let offset = usize::try_from(height.checked_sub(1)?).ok()?;
        self.entries.get(offset)
    }

    pub fn id_at(&self, height: u64) -> Option<Hash> {
        if height == 0 {
            return Some(self.genesis);
        }
        self.block(height).map(CheckedBlock::id)
    }

    pub fn median_at(&self, height: u64) -> Result<u64, Error> {
        median_time(&self.active().parameters, &self.times, height)
    }

    pub fn next_work(&self) -> Result<u64, Error> {
        self.next_work_after(self.height())
    }

    pub(crate) fn next_work_after(&self, height: u64) -> Result<u64, Error> {
        let end = usize::try_from(height).map_err(|_| ARITHMETIC)?;
        let times = self.times.get(..=end).ok_or(ARITHMETIC)?;
        let work = self.block(height).map_or(0, |b| b.header().work);
        next_work(&self.active_at(height).parameters, times, work)
    }

    /// RandomX key for the next header on this checked branch.
    pub fn next_work_key(&self) -> Result<Hash, Error> {
        self.id_at(work_key_height(self.child_height()?)?)
            .ok_or(WORK_UNAVAILABLE)
    }

    pub(crate) fn prepare_branch_work(&self) {
        let current = self.next_work_key().ok();
        let upcoming = prepared_key_height(self.height()).and_then(|height| self.id_at(height));
        prepare_work_keys(current.as_ref(), upcoming.as_ref());
    }

    /// L[0]=0 followed by the actual heights of regular improvements.
    pub fn success_heights(&self) -> &[u64] {
        &self.successes
    }

    pub fn last_target(&self) -> u64 {
        self.entries.last().map_or_else(
            || self.genesis_rules.parameters.get("InitialTarget"),
            |b| b.header().last_target,
        )
    }

    pub(crate) fn last_reset(&self) -> u64 {
        self.entries.last().map_or(0, |b| b.r)
    }

    pub(crate) fn last_transition(&self) -> u64 {
        self.last_transition_at(self.height())
    }

    pub(crate) fn last_transition_at(&self, height: u64) -> u64 {
        self.block(height).map_or(0, |block| block.last_transition)
    }

    fn capacity_at(&self, height: u64) -> Exponents {
        self.block(height)
            .map_or(Exponents::default(), |b| b.next_capacity)
    }

    pub(crate) fn live_capacity(&self) -> Exponents {
        self.capacity_at(self.height())
    }

    fn start_trial(&self, a: u64) -> Result<(Trial, RegistrationStart), Error> {
        self.start_trial_at(a, self.height())
    }

    pub(crate) fn start_trial_at(
        &self,
        a: u64,
        height: u64,
    ) -> Result<(Trial, RegistrationStart), Error> {
        let parent = a.checked_sub(1).ok_or(ARITHMETIC)?;
        if parent > height || height > self.height() {
            return Err(Error::InvalidValue("missing trial anchor"));
        }
        let active = self.active_at(height);
        let table = &active.parameters;
        let r = self.block(parent).map_or(0, |b| b.r);
        let heights = TrialHeights::new(table, r, a)?;
        let anchor = self
            .id_at(parent)
            .ok_or(Error::InvalidValue("missing trial anchor"))?;
        Ok((
            Trial { heights, anchor },
            RegistrationStart {
                context: TrainingContext {
                    net: (self.network, active.fork),
                    anchor,
                    start: a,
                    trial: heights.j,
                },
                heights: nacre_rules::trials::TrialHeights {
                    start: heights.a,
                    close: heights.c,
                    draw_input: heights.s,
                    buried: heights.f - 1,
                    first_use: heights.f,
                    landing: heights.b,
                },
                frozen: self.capacity_at(parent),
            },
        ))
    }

    pub(crate) fn landing(&self) -> Result<Option<(Trial, RegistrationStart)>, Error> {
        let table = &self.active().parameters;
        table
            .trials()
            .due_with_maturity(
                self.child_height()?,
                self.last_transition(),
                table.value(7, "Maturity") as u64,
            )
            .map_err(|_| Error::InvalidValue("landing schedule"))?
            .map(|due| self.start_trial(due.start))
            .transpose()
    }

    pub(crate) fn registrations(&self) -> Result<Vec<(Trial, RegistrationStart)>, Error> {
        self.active()
            .parameters
            .trials()
            .registering_starts(self.child_height()?, self.last_transition())
            .map_err(|_| Error::InvalidValue("registration schedule"))?
            .into_iter()
            .flatten()
            .map(|a| self.start_trial(a))
            .collect()
    }

    pub(crate) fn opening(&self) -> Result<(Trial, RegistrationStart), Error> {
        self.start_trial(self.child_height()?)
    }

    /// The possible landing for the next block, or its opening at early heights.
    pub fn trial(&self) -> Result<Trial, Error> {
        Ok(match self.landing()? {
            Some((trial, _)) => trial,
            None => self.opening()?.0,
        })
    }

    /// Resolve a live staggered trial at its explicit start height.
    pub fn trial_at(&self, start: u64) -> Result<Trial, Error> {
        if start <= self.last_transition() {
            return Err(Error::InvalidValue("cancelled trial"));
        }
        let trial = self.start_trial(start)?.0;
        if trial.heights.b < self.child_height()? {
            return Err(Error::InvalidValue("expired trial"));
        }
        Ok(trial)
    }

    #[cfg(test)]
    pub(crate) fn wire_limits(&self, header: &BlockHeader) -> Result<WireLimits, Error> {
        self.wire_limits_for(header, self.rejection_at(header.height).is_some())
    }

    pub(crate) fn wire_limits_for(
        &self,
        header: &BlockHeader,
        transition: bool,
    ) -> Result<WireLimits, Error> {
        self.wire_limits_with(transition, header.gain > 0)
    }

    #[allow(dead_code, reason = "used by the ordinary block producer")]
    pub(crate) fn ordinary_wire_limits(&self) -> Result<WireLimits, Error> {
        self.wire_limits_with(false, false)
    }

    /// 08 §6.5 sibling: the form follows the schedule and the rows. Gain is
    /// not a sibling predicate, so it never selects the limits.
    pub(crate) fn sibling_wire_limits(
        &self,
        header: &BlockHeader,
        transition: bool,
    ) -> Result<WireLimits, Error> {
        self.wire_limits_with(transition, header.item_count != 0)
    }

    fn wire_limits_with(&self, transition: bool, improvement: bool) -> Result<WireLimits, Error> {
        let capacity = self.active().parameters.capacity();
        let live = self.live_capacity();
        if transition {
            return Ok(capacity.wire_limits(live, []));
        }
        let effective = if improvement {
            live.landing(
                self.landing()?
                    .ok_or(Error::InvalidValue("no landing"))?
                    .1
                    .frozen,
            )
        } else {
            live
        };
        Ok(capacity.wire_limits(
            effective,
            self.registrations()?
                .iter()
                .map(|(_, start)| start.frozen.registration),
        ))
    }

    pub fn demand(&self) -> Result<u64, Error> {
        self.demand_at(self.height())
    }

    /// The demand this branch will have at a later parent height when no
    /// edit lands before it. A local dry run reads its landing parent's.
    pub fn demand_at(&self, height: u64) -> Result<u64, Error> {
        if height < self.height() {
            return Err(Error::InvalidValue("demand height"));
        }
        let parameters = &self.active().parameters;
        let drought = (height - self.last_reset()) / parameters.get("TrialBlocks");
        checked_target(parameters, &self.successes, self.last_target(), drought)
    }

    /// The complete registration window, including blocks with empty lists.
    /// Use the body IDs to retrieve the registrations for replay.
    pub fn registration_blocks(&self) -> Result<&[CheckedBlock], Error> {
        self.registration_blocks_at(self.trial()?.heights.a)
    }

    pub fn registration_blocks_at(&self, start: u64) -> Result<&[CheckedBlock], Error> {
        let heights = self.trial_at(start)?.heights;
        let first = usize::try_from(heights.a - 1).map_err(|_| ARITHMETIC)?;
        let end = usize::try_from(heights.c).map_err(|_| ARITHMETIC)?;
        self.entries
            .get(first..end)
            .ok_or(Error::InvalidValue("incomplete registration window"))
    }

    /// The delay may start at s, before the K checked descendants arrive.
    pub fn draw_input(&self) -> Result<DrawInput, Error> {
        self.draw_input_at(self.trial()?.heights.a)
    }

    pub fn draw_input_at(&self, start: u64) -> Result<DrawInput, Error> {
        let s = self.trial_at(start)?.heights.s;
        Ok(DrawInput {
            network: self.network,
            fork: self.active().fork,
            s,
            block_id: self
                .id_at(s)
                .ok_or(Error::InvalidValue("missing draw block"))?,
        })
    }

    /// Check the claims of an improvement in the next block. Always derive
    /// the anchor, inclusion window and draw from the current checked parent.
    pub fn verify_trial(&self, proof: &TrialProof) -> Result<SeedInput, Error> {
        let (Trial { heights, anchor }, _) =
            self.landing()?.ok_or(Error::InvalidValue("no landing"))?;
        if !heights.can_improve(self.child_height()?)
            || proof.anchor != anchor
            || proof.start != heights.a
            || proof.trial != heights.j
            || proof.draw_height != heights.s
        {
            return Err(Error::InvalidValue("improvement trial"));
        }
        self.verify_seed(self.draw_input()?, proof)
    }

    /// Check the claims of a live trial's draw at its explicit start, from
    /// its draw block on, as for its landing. A local dry run uses this.
    pub fn verify_trial_at(&self, proof: &TrialProof) -> Result<SeedInput, Error> {
        let Trial { heights, anchor } = self.trial_at(proof.start)?;
        if proof.anchor != anchor
            || proof.start != heights.a
            || proof.trial != heights.j
            || proof.draw_height != heights.s
        {
            return Err(Error::InvalidValue("improvement trial"));
        }
        self.verify_seed(self.draw_input_at(heights.a)?, proof)
    }

    fn verify_seed(&self, input: DrawInput, proof: &TrialProof) -> Result<SeedInput, Error> {
        if proof.draw_block != input.block_id {
            return Err(Error::InvalidValue("wrong draw block"));
        }
        let seed = proof.delay.verify(&input, &self.active().parameters)?;
        if seed.hash() != proof.seed {
            return Err(Error::InvalidValue("wrong seed"));
        }
        Ok(seed)
    }

    fn check_parent_link(&self, header: &BlockHeader) -> Result<(), Error> {
        self.ensure_running()?;
        if header.height != self.child_height()? || header.parent != self.tip_id() {
            return Err(Error::InvalidValue("block link"));
        }
        Ok(())
    }

    fn check_link(&self, header: &BlockHeader, id: Hash) -> Result<(), Error> {
        self.check_parent_link(header)?;
        if self.excluded.contains(&(header.height, id)) {
            return Err(Error::InvalidValue("invalidated block"));
        }
        Ok(())
    }

    /// Check an ordinary child without changing the branch or its weight.
    pub fn stage(&self, header: BlockHeader) -> Result<StagedHeader, Error> {
        self.stage_envelope(
            HeaderEnvelope::new(BlockVersion::Prepared, header),
            None,
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn stage_transition(
        &self,
        header: BlockHeader,
        active: ActiveRules,
    ) -> Result<StagedHeader, Error> {
        self.stage_envelope(
            HeaderEnvelope::new(BlockVersion::Prepared, header),
            Some(active),
            None,
        )
    }

    /// Stage a framed header on the checked parent. Replay supplies the
    /// independently resolved resulting rules for a scheduled outcome and
    /// the authenticated landing schedule for a v7 regular comparison.
    pub fn stage_envelope(
        &self,
        envelope: HeaderEnvelope,
        transition: Option<ActiveRules>,
        schedule: Option<&Schedule>,
    ) -> Result<StagedHeader, Error> {
        if let Some(active) = &transition {
            self.check_transition_work_rules(active)?;
        }
        let (id, shape) = self.check_mined_fields(
            envelope.fields(),
            envelope.version(),
            transition.as_ref(),
            schedule,
            true,
        )?;
        envelope.verify_work(&self.next_work_key()?)?;
        self.stage_checked(envelope, id, shape, transition)
    }

    fn check_transition_work_rules(&self, active: &ActiveRules) -> Result<(), Error> {
        if !self.active().parameters.same_work_rules(&active.parameters) {
            return Err(Error::InvalidValue("changed work rules"));
        }
        Ok(())
    }

    pub(crate) fn check_work_before_activation<'a>(
        &'a self,
        header: &'a BlockHeader,
    ) -> Result<CheckedWork<'a>, Error> {
        let id = header.id();
        self.check_link(header, id)?;
        self.check_split(header.height, header.parent, id)?;
        self.check_network(header, self.fork_at(header.height))?;
        self.check_work_fields(header)?;
        header.verify_work(&self.next_work_key()?)?;
        Ok(CheckedWork {
            order: self,
            header,
        })
    }

    fn stage_checked(
        &self,
        envelope: HeaderEnvelope,
        id: Hash,
        shape: ComparisonShape,
        transition: Option<ActiveRules>,
    ) -> Result<StagedHeader, Error> {
        self.check_progress(envelope.fields(), transition.as_ref())?;
        Ok(StagedHeader {
            envelope: Arc::new(envelope),
            shape,
            id,
            transition,
        })
    }

    #[cfg(test)]
    fn check_mined(
        &self,
        header: &BlockHeader,
        transition: Option<&ActiveRules>,
    ) -> Result<Hash, Error> {
        let (id, _) =
            self.check_mined_fields(header, BlockVersion::Prepared, transition, None, true)?;
        header.verify_work(&self.next_work_key()?)?;
        Ok(id)
    }

    /// 08 §6.5 filing target: every mined-header check except receipts.
    pub(crate) fn check_filing_target(
        &self,
        envelope: &HeaderEnvelope,
        transition: Option<&ActiveRules>,
        schedule: Option<&Schedule>,
    ) -> Result<ComparisonShape, Error> {
        let (_, shape) = self.check_mined_fields(
            envelope.fields(),
            envelope.version(),
            transition,
            schedule,
            false,
        )?;
        envelope.verify_work(&self.next_work_key()?)?;
        Ok(shape)
    }

    fn check_mined_fields(
        &self,
        header: &BlockHeader,
        version: BlockVersion,
        transition: Option<&ActiveRules>,
        schedule: Option<&Schedule>,
        receipts: bool,
    ) -> Result<(Hash, ComparisonShape), Error> {
        self.check_parent_link(header)?;
        let shape = self.check_header_fields(header, version, transition, schedule, receipts)?;
        let id = header.id_for(version);
        if self.excluded.contains(&(header.height, id)) {
            return Err(Error::InvalidValue("invalidated block"));
        }
        self.check_split(header.height, header.parent, id)?;
        Ok((id, shape))
    }

    /// Validate an ordinary child without crediting its nonce-dependent work.
    pub(crate) fn check_ordinary_template(
        &self,
        header: &BlockHeader,
        version: BlockVersion,
        schedule: Option<&Schedule>,
    ) -> Result<ComparisonShape, Error> {
        self.check_parent_link(header)?;
        let shape = self.check_header_fields(header, version, None, schedule, true)?;
        self.check_progress(header, None)?;
        Ok(shape)
    }

    /// Validate a scheduled child without crediting its nonce-dependent work.
    pub(crate) fn check_transition_template(
        &self,
        header: &BlockHeader,
        version: BlockVersion,
        active: &ActiveRules,
    ) -> Result<(), Error> {
        self.check_parent_link(header)?;
        self.check_transition_work_rules(active)?;
        self.check_header_fields(header, version, Some(active), None, true)?;
        self.check_progress(header, Some(active))
    }

    fn check_header_fields(
        &self,
        header: &BlockHeader,
        version: BlockVersion,
        transition: Option<&ActiveRules>,
        schedule: Option<&Schedule>,
        receipts: bool,
    ) -> Result<ComparisonShape, Error> {
        let active = transition.unwrap_or_else(|| self.active());
        let table = &active.parameters;
        if self.rejection_at(header.height).is_some() && transition.is_none() {
            return Err(Error::InvalidValue("split ancestry"));
        }
        if !self.splits.is_empty() && active.fork != self.fork_at(header.height) {
            return Err(Error::InvalidValue("split domain"));
        }
        self.check_network(header, active.fork)?;
        BlockVersion::for_parameters(table).check(version)?;
        if header.rules != active.rules
            || header.parameters != table.hash()
            || header.pool != active.pool
            || header.guards != active.guards
        {
            return Err(Error::InvalidValue("block domain"));
        }
        header.validate_common(table, receipts)?;
        let safety = if transition.is_some() {
            self.active().parameters.is_founding()
        } else {
            table.is_founding()
        };
        let shape = if safety {
            let gain = if receipts {
                header.gain
            } else {
                u64::from(transition.is_none() && header.item_count != 0)
            };
            let rows = if transition.is_some() {
                self.active().parameters.safety_rows()
            } else {
                table.safety_rows()
            };
            ComparisonShape::safety_header(rows, transition.is_some(), gain, header.item_count)?
        } else if receipts {
            ComparisonShape::for_header(
                version,
                schedule,
                transition.is_some(),
                header.gain,
                header.item_count,
            )?
        } else {
            ComparisonShape::for_filing(version, schedule, transition.is_some(), header.item_count)?
        };
        if (version == BlockVersion::Active || safety)
            && header.bond == 0
            && shape.comparisons() > 1
        {
            return Err(Error::InvalidValue("mining proof or bond"));
        }
        let live = self.live_capacity();
        let registering = if transition.is_some() {
            Vec::new()
        } else {
            self.registrations()?
        };
        let bounds = table.capacity().wire_limits(
            live,
            registering
                .iter()
                .map(|(_, start)| start.frozen.registration),
        );
        let package = u128::from(header.package_bytes);
        // An ordinary BlockBody 8 may list one coverage page whose supplement
        // adds one live PayloadBudget to the package and to BlockBytes. The
        // body's option decides the exact total.
        let page = if version == BlockVersion::Founding && transition.is_none() {
            bounds.payload
        } else {
            0
        };
        if (version == BlockVersion::Active && package < 7)
            || (version == BlockVersion::Founding
                && package < crate::wire::founding::EMPTY_BODY.len() as u128)
            || package
                > bounds
                    .body
                    .saturating_add(bounds.payload)
                    .saturating_add(page)
            || package + header.encoded_len() as u128 > bounds.block.saturating_add(page)
            || !nacre_rules::capacity::ScaledLimit::new(1, live.score)
                .allows(u128::from(shape.comparisons()))
        {
            return Err(Error::InvalidValue("header package or comparison bounds"));
        }
        self.check_work_fields(header)?;
        Ok(shape)
    }

    fn check_network(&self, header: &BlockHeader, fork: u32) -> Result<(), Error> {
        if header.network != self.network || header.genesis != self.genesis || header.fork != fork {
            return Err(Error::InvalidValue("block domain"));
        }
        Ok(())
    }

    fn check_work_fields(&self, header: &BlockHeader) -> Result<(), Error> {
        let median = u128::from(self.median_at(self.height())?);
        let time = u128::from(header.time_ms);
        let latest = median
            .checked_add(u128::from(self.active().parameters.get("BlockDrift")))
            .ok_or(ARITHMETIC)?;
        if time <= median || time > latest {
            return Err(Error::InvalidValue("block median time"));
        }
        if header.work != self.next_work()? {
            return Err(Error::InvalidValue("block difficulty"));
        }
        Ok(())
    }

    fn check_progress(
        &self,
        header: &BlockHeader,
        transition: Option<&ActiveRules>,
    ) -> Result<(), Error> {
        let improvements = self.entries.last().map_or(0, |b| b.header().improvements);
        let model = self
            .entries
            .last()
            .map_or(self.genesis_model, |b| b.header().model);
        if header.gain == 0 {
            if header.improvements != improvements || header.last_target != self.last_target() {
                return Err(Error::InvalidValue("changed improvement history"));
            }
            if let Some(active) = transition {
                let table = &active.parameters;
                if !(table.get("Floor")..=table.get("TargetMax")).contains(&header.last_target) {
                    return Err(Error::InvalidValue("transition target or comparison count"));
                }
            }
            if header.item_count == 0 && header.model != model {
                return Err(Error::InvalidValue("changed model without comparison"));
            }
        } else if transition.is_some()
            || header.item_count == 0
            || !self.trial()?.heights.can_improve(header.height)
            || header.improvements != improvements.checked_add(1).ok_or(ARITHMETIC)?
            || header.last_target != self.demand()?
            || header.gain < header.last_target
        {
            return Err(Error::InvalidValue("improvement progress"));
        }
        Ok(())
    }

    /// Component tests isolate the clock and schedule from full settlement.
    #[cfg(test)]
    pub(crate) fn settle(
        &mut self,
        staged: &StagedHeader,
        bytes: &[u8],
        validate: impl FnOnce(&BlockHeader, &[u8]) -> Result<CheckedBody, Error>,
    ) -> Result<Hash, Error> {
        self.check_envelope(staged, bytes)?;
        let block = self.check_body(staged, validate(staged.header(), bytes)?)?;
        self.push_checked(block)?;
        Ok(staged.id)
    }

    #[cfg(test)]
    fn check_envelope(&self, staged: &StagedHeader, bytes: &[u8]) -> Result<(), Error> {
        let header = staged.header();
        // A staged candidate can outlive a reorg. The exact parent commits
        // all the history used for its work, time and progress checks.
        self.check_link(header, staged.id)?;
        let limits = self.wire_limits(header)?;
        let size = bytes.len() as u128;
        let package = u128::from(header.package_bytes);
        if size > limits.body
            || size > package
            || package > limits.body.saturating_add(limits.payload)
            || package + header.encoded_len() as u128 > limits.block
        {
            return Err(Error::InvalidValue("block byte limits"));
        }
        header.verify_body_id(bytes)?;
        staged.envelope().check_body_prefix(bytes)
    }

    pub(crate) fn check_improvement_shape(
        &self,
        header: &BlockHeader,
        trial: &TrialProof,
        gains: &[u64],
        shape: ComparisonShape,
    ) -> Result<(), Error> {
        let floor = self.active().parameters.get("Floor");
        if gains.len() as u64 != shape.comparisons()
            || header.item_count != shape.item_count()
            || gains.iter().any(|&g| g < floor)
        {
            return Err(Error::InvalidValue("accepted edit gains"));
        }
        let total = gains.iter().try_fold(0u128, |sum, &g| {
            sum.checked_add(u128::from(g)).ok_or(ARITHMETIC)
        })?;
        if narrow(total)? != header.gain {
            return Err(Error::InvalidValue("block gain"));
        }
        self.verify_trial(trial)?;
        Ok(())
    }

    pub(crate) fn check_body(
        &self,
        staged: &StagedHeader,
        body: CheckedBody,
    ) -> Result<CheckedBlock, Error> {
        let header = staged.header();
        let active = staged.transition.as_ref().unwrap_or_else(|| self.active());
        let accepted = match body {
            CheckedBody::Ordinary
                if staged.transition.is_none() && header.gain == 0 && header.item_count == 0 =>
            {
                0
            }
            CheckedBody::Transition if staged.transition.is_some() => 0,
            CheckedBody::Improvement { trial, gains } if header.gain != 0 => {
                self.check_improvement_shape(header, &trial, &gains, staged.shape)?;
                gains.len() as u128
            }
            CheckedBody::Repair { trial }
                if staged.transition.is_none()
                    && header.gain == 0
                    && staged.shape.comparisons() == 1
                    && active.parameters.is_founding() =>
            {
                self.verify_trial(&trial)?;
                1
            }
            _ => return Err(Error::InvalidValue("body and header disagree")),
        };
        let success = header.gain != 0;
        let block = CheckedBlock {
            envelope: staged.envelope.clone(),
            id: staged.id,
            chainwork: self
                .chainwork()
                .checked_add(u128::from(header.work))
                .ok_or(ARITHMETIC)?,
            accepted_edits: self.entries.last().map_or(0, |block| block.accepted_edits) + accepted,
            active: active.clone(),
            r: if success || staged.transition.is_some() {
                header.height
            } else {
                self.last_reset()
            },
            last_transition: if staged.transition.is_some() {
                header.height
            } else {
                self.last_transition()
            },
            next_capacity: self.live_capacity(),
        };
        Ok(block)
    }

    /// Run the fallible steps of `push_checked` without pushing. After this
    /// succeeds, `push_checked` of the same block cannot fail (12 §2: the
    /// journal commit precedes the history push).
    pub(crate) fn prepare_push(&mut self, block: &CheckedBlock) -> Result<(), Error> {
        self.check_link(block.header(), block.id)?;
        self.entries
            .try_reserve(1)
            .map_err(|_| Error::AllocationFailed)?;
        self.times
            .try_reserve(1)
            .map_err(|_| Error::AllocationFailed)?;
        if block.header().gain != 0 {
            self.successes
                .try_reserve(1)
                .map_err(|_| Error::AllocationFailed)?;
        }
        Ok(())
    }

    pub(crate) fn push_checked(&mut self, block: CheckedBlock) -> Result<(), Error> {
        let header = block.header();
        self.check_link(header, block.id)?;
        let success = header.gain != 0;
        self.entries
            .try_reserve(1)
            .map_err(|_| Error::AllocationFailed)?;
        self.times
            .try_reserve(1)
            .map_err(|_| Error::AllocationFailed)?;
        if success {
            self.successes
                .try_reserve(1)
                .map_err(|_| Error::AllocationFailed)?;
            self.successes.push(header.height);
        }
        self.times.push(header.time_ms);
        let prepare = preparation_height(header.height).then_some(block.id);
        self.entries.push(block);
        if let Some(key) = prepare {
            prepare_work(&key);
        }
        Ok(())
    }
}

pub(crate) const ANCESTRY_RULES_UNAVAILABLE: Error = Error::InvalidValue("missing ancestry rules");

impl BlockHistory {
    /// Check a 12 Ancestry page against the authenticated time window
    /// without copying an entire prefix or awarding header-only work.
    pub(crate) fn check_page<'a>(
        &'a self,
        height: u64,
        raw: &[u8],
        expected: Hash,
        activation: Option<u64>,
        checked_rules: impl Fn(&Hash) -> Option<&'a ActiveRules>,
    ) -> Result<(), Error> {
        use nacre_codec::{Decode, HashContext, Reader, VarU64, h};
        let mut active = self
            .block(height)
            .map_or(&self.genesis_rules, |b| &b.active);
        let table = &active.parameters;
        if raw.len() as u64 > table.get("ObjectLimit") {
            return Err(Error::InvalidValue("ancestry bytes"));
        }
        let mut r = Reader::new(raw);
        let page_version = BlockVersion::read(&mut r)?;
        let mut parent = Hash::decode(&mut r)?;
        let count = VarU64::decode(&mut r)?.0;
        if self.id_at(height) != Some(parent)
            || !(1..=crate::proofs::ANCESTRY_HEADERS).contains(&count)
        {
            return Err(Error::InvalidValue("ancestry context"));
        }
        let n = height as usize + 1;
        let needed = usize::try_from(crate::clock::work_history(table)).map_err(|_| ARITHMETIC)?;
        let mut times = self.times[n.saturating_sub(needed)..n].to_vec();
        let mut work = self.block(height).map_or(0, |b| b.header().work);
        let mut ids = Vec::with_capacity(count as usize);
        let mut work_checks = Vec::with_capacity(count as usize);
        for offset in 0..count {
            let parent_height = height.checked_add(offset).ok_or(ARITHMETIC)?;
            let child = parent_height.checked_add(1).ok_or(ARITHMETIC)?;
            let prior = &active.parameters;
            let remaining = r.remaining_bytes();
            let envelope = HeaderEnvelope::read(&mut r)?;
            let header = envelope.fields();
            let wire = &remaining[..remaining.len() - r.remaining()];
            let id = h(HashContext::BlockHeader, wire);
            let median = median_time(prior, &times, times.len() as u64 - 1)?;
            work = crate::clock::next_work_at(prior, parent_height, &times, work)?;
            if header.network != self.network
                || header.genesis != self.genesis
                || header.parent != parent
                || header.fork != self.fork_at(child)
                || header.height != child
                || header.work != work
                || header.time_ms <= median
                || header.time_ms - median > prior.get("BlockDrift")
            {
                return Err(Error::InvalidValue("ancestry header"));
            }
            self.check_split(child, parent, id)?;
            if offset + 1 == count && id != expected {
                return Err(Error::InvalidValue("ancestry endpoint"));
            }
            // A lock first reached in this page cannot activate within it.
            let next = match checked_rules(&id) {
                Some(checked) => checked,
                None if activation == Some(child) || self.rejection_at(child).is_some() => {
                    return Err(ANCESTRY_RULES_UNAVAILABLE);
                }
                None => active,
            };
            let version = BlockVersion::for_parameters(&next.parameters);
            version.check(envelope.version())?;
            if offset + 1 == count {
                version.check(page_version)?;
            }
            if !prior.same_work_rules(&next.parameters) {
                return Err(Error::InvalidValue("changed work rules"));
            }
            match version {
                BlockVersion::Prepared | BlockVersion::Founding => {
                    header.validate(prior)?;
                    header.validate(&next.parameters)?;
                }
                BlockVersion::Active => {
                    header.validate_common(prior, true)?;
                    header.validate_common(&next.parameters, true)?;
                }
            }
            if header.rules != next.rules
                || header.parameters != next.parameters.hash()
                || header.pool != next.pool
                || header.guards != next.guards
            {
                return Err(Error::InvalidValue("ancestry rules"));
            }
            let key_height = work_key_height(child)?;
            let key = if key_height <= height {
                self.id_at(key_height)
            } else {
                ids.get((key_height - height - 1) as usize).copied()
            }
            .ok_or(WORK_UNAVAILABLE)?;
            ids.push(id);
            times.push(header.time_ms);
            parent = id;
            active = next;
            work_checks.push((key, wire, work));
        }
        if r.remaining() != 0 {
            return Err(Error::InvalidValue("ancestry endpoint"));
        }
        for (key, wire, work) in work_checks {
            crate::verify_work_bytes(&key, wire, work)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod template_tests {
    use super::*;
    use nacre_codec::{HashContext, Network, h};

    #[test]
    fn ordinary_template_checks_fields_and_mined_header_checks_work() {
        let _work = crate::work::test_work();
        let zero = [0; 32];
        let table = OrderParameters::private_tiny();
        let genesis = Genesis {
            network: Network::Devnet,
            time_ms: 0,
            zero_model: zero,
            initial_state: zero,
            rules: zero,
            parameters: table.hash(),
            reward_table: zero,
            pool: zero,
            guards: zero,
            tokenizer: zero,
        };
        let order = BlockHistory::new(&genesis, &table).unwrap();
        let empty = h(HashContext::MerkleEmpty, &[]);
        let body = [6, 0, 0, 0, 0, 0, 0];
        let mut template = BlockHeader {
            network: order.network(),
            fork: 0,
            genesis: order.genesis_id(),
            parent: order.tip_id(),
            height: 1,
            time_ms: 600_000,
            work: order.next_work().unwrap(),
            producer: zero,
            rules: zero,
            parameters: table.hash(),
            pool: zero,
            guards: zero,
            model: zero,
            state: zero,
            tx_count: 0,
            tx_root: empty,
            witness_root: empty,
            receipt_root: empty,
            item_count: 0,
            item_root: empty,
            gain: 0,
            last_target: order.last_target(),
            improvements: 0,
            body_id: h(HashContext::BlockBody, &body),
            package_bytes: body.len() as u64,
            part_root: nacre_codec::merkle_root(&[&body]),
            bond: 0,
            score_auth: None,
            nonce: 0,
        };
        let limit = order.ordinary_wire_limits().unwrap();
        assert!(u128::from(template.package_bytes) <= limit.body);
        let key = order.next_work_key().unwrap();
        let mined = crate::work::mine_for_test(template.clone(), &key);
        while template.verify_work(&key).is_ok() {
            template.nonce += 1;
        }
        assert!(
            order
                .check_ordinary_template(&template, BlockVersion::Prepared, None)
                .is_ok()
        );
        assert_eq!(
            order.check_mined(&template, None),
            Err(Error::InvalidValue("block puzzle"))
        );
        assert_eq!(order.check_mined(&mined, None), Ok(mined.id()));
        let mut wrong = template.clone();
        wrong.fork += 1;
        assert_eq!(
            order.check_ordinary_template(&wrong, BlockVersion::Prepared, None),
            Err(Error::InvalidValue("block domain"))
        );
        wrong = template;
        wrong.time_ms = 0;
        assert_eq!(
            order.check_ordinary_template(&wrong, BlockVersion::Prepared, None),
            Err(Error::InvalidValue("block median time"))
        );
    }
}
