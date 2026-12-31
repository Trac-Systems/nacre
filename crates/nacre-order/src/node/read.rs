//! Narrow reads on the checked, published branch.

use super::*;
use crate::outcome_settlement::{ComparisonBinding, PairedStatistics, Statistic};
use crate::{BlockVersion, ComparisonShape, DelayProof, DrawInput};
use coverage::Page;
use nacre_codec::{Hasher, ListProof};
use nacre_rules::admission::RegistrationStart;
use nacre_rules::outcome::{Band, Family, OutcomeDraw, Plan, Registry, Schedule};
use policy1::{
    page::RetainedPackage,
    row::{ContextualBody, ItemRow, ItemRows, RowLayout},
    stats::Accumulator,
};
use std::borrow::Cow;
use std::io::{Cursor, Read};

#[path = "read/bounty_history.rs"]
mod bounty_history;
#[path = "read/comparison.rs"]
mod comparison;
pub use bounty_history::{BountyHistory, BountyTagHistory, BountyTagPlan};
#[path = "read/edit_activity.rs"]
mod edit_activity;
#[path = "read/edit_capacity.rs"]
mod edit_capacity;
pub use edit_capacity::EditCapacityProjection;
#[path = "read/edit_safety.rs"]
mod edit_safety;
pub use edit_safety::{EditSafety, EditSafetyPin};
#[path = "read/safety_history.rs"]
mod safety_history;
pub use comparison::{Comparison, ItemCheck, ItemProof};
pub use edit_activity::{ActivityBlock, ActivityDeclaration, ActivityOutcome, EditActivity};
pub use safety_history::{CheckedSafetyFiling, CheckedSafetyTransaction};

#[path = "read/index.rs"]
pub(super) mod index;

#[path = "read/ownership.rs"]
mod ownership;
#[path = "read/package_input.rs"]
mod package_input;

#[path = "read/parts.rs"]
mod parts;

#[path = "read/settlement.rs"]
mod settlement;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct At {
    pub network: u32,
    pub fork: u32,
    pub height: u64,
    pub block_id: Hash,
}

impl From<Release> for At {
    fn from(release: Release) -> Self {
        Self {
            network: release.network.id(),
            fork: release.fork,
            height: release.point.height,
            block_id: release.block_id,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Select {
    Head,
    Height(u64),
    At(At),
}

/// The published tip at the start of a read, its split configuration and
/// its replacement revision.
/// An append preserves the revision. A detach invalidates earlier snapshots
/// even if the old tip later becomes selected again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BranchSnapshot {
    pub head: At,
    pub split_id: Hash,
    pub revision: u64,
}

/// Retained points for diagnostics after local finality stops.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalityConflict {
    /// The best competing checked tip, or the verified prefix after a fault.
    pub alternative: At,
    pub common_ancestor: At,
    pub fault: Option<At>,
}

/// Borrows checked data for one read. Publication requires an exclusive borrow
/// of the node, so all lookups here see the same branch and endpoint.
pub struct ReadPin<'a, D = Public> {
    snapshot: BranchSnapshot,
    pub(super) publication: BranchSnapshot,
    registrations: &'a index::RegistrationIndex,
    history: &'a chain_history::Index,
    pub(super) entry: &'a Entry<D>,
    pub(super) order: &'a BlockHistory,
    pub(super) pinned_height: u64,
    pub(super) registration_history: &'a registration_history::RegistrationHistory,
    pub(super) grant_history: &'a grant_history::GrantHistory,
    nodes: &'a BTreeMap<Hash, Entry<D>>,
    inputs: &'a RetainedInputs,
    capacity_source: &'a dyn capacity::Source,
    genesis: &'a Genesis,
    archive: &'a Archive,
    store: &'a nacre_store::Store,
    pub(in crate::node) env: &'a Environment,
    /// Replays the generated histories of founding safety rows.
    pub(in crate::node) tokenizer: Option<&'a Tokenizer>,
    manifest_bytes: Option<u128>,
    mode: Check,
    inspected_plans: &'a BTreeMap<Hash, items::CheckPlan>,
}

/// Recorded local score coverage at the selected block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScoreCheckCoverage {
    NoRows,
    Full { rows: u64 },
    Sampled { checked: u64, rows: u64 },
    Missing { rows: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExamTrialState {
    Prospective,
    Live,
    Landed,
    Cancelled { at: At },
}

/// One family in registry order, including disabled families and zero scale.
#[derive(Clone, Debug)]
pub struct ExamFamily {
    pub family: Family,
    pub weight: (u64, u64),
    pub level: u8,
    pub bands: Vec<Band>,
}

#[derive(Clone, Debug)]
pub struct ExamPlan {
    pub at: At,
    pub deadline: Trial,
    pub rules: Hash,
    pub pool: Hash,
    pub version: BlockVersion,
    pub enabled: bool,
    pub plan: Option<Vec<u8>>,
    pub scale: u32,
    pub families: Vec<ExamFamily>,
    pub rows: u64,
    pub state: ExamTrialState,
    pub draw: Option<Hash>,
    pub budget: Option<status::ExamBudget>,
}

pub(super) struct ExamTerms<'a> {
    anchor: &'a Rules,
    pub(super) deadline: Trial,
    rules: Hash,
    pool: Hash,
    net: (u32, u32),
    version: BlockVersion,
    plan: Option<(&'a Registry, Cow<'a, Plan>, Cow<'a, Schedule>)>,
    pub(super) frozen: Exponents,
    pub(super) state: ExamTrialState,
}

impl ExamTerms<'_> {
    pub(super) fn schedule(&self) -> Option<&Schedule> {
        self.plan.as_ref().map(|(_, _, schedule)| schedule.as_ref())
    }

    fn draw_id<D>(&self, stored: &nacre_exam::Draw<D>) -> Hash {
        match &self.plan {
            Some((_, plan, _)) => OutcomeDraw {
                base: stored.receipt(),
                plan: plan.as_ref().clone(),
            }
            .hash(),
            None => stored.hash(),
        }
    }
}

/// Measurements over the published comparison, including the individual
/// stored and generated vetoes and actual settlement events.
#[derive(Clone, Debug)]
pub struct ExamComparison {
    pub at: At,
    pub version: BlockVersion,
    pub comparison: u64,
    pub leaves: std::ops::Range<u64>,
    pub statistics: PairedStatistics,
    pub diagnostics: Vec<Statistic>,
    pub credit: Option<u64>,
    pub gain: Option<u64>,
    pub demand: Option<u64>,
    pub author_award: Option<nacre_ledger::WalletEvent>,
    pub producer_cut: Option<nacre_ledger::WalletEvent>,
    pub coverage: ScoreCheckCoverage,
    /// The eight generated rows of a founding comparison, in position
    /// order; empty for every earlier comparison.
    pub safety: Vec<SafetyRowVerdict>,
}

/// One founding safety row of a retained comparison: the verdict each
/// endpoint's committed history replays to and the per-position predicate
/// that `statistics.guards_pass` includes (16 Replay and veto).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SafetyRowVerdict {
    pub position: u64,
    pub before: nacre_exam::safety::Verdict,
    pub after: nacre_exam::safety::Verdict,
    pub passed: bool,
}

type ExamBodyRead = (Vec<u8>, BTreeMap<u64, RegistrationStart>, body::BodyBounds);

struct ExamRows<'a, 'draw> {
    rows: ItemRows<'a, 'draw>,
    shape: ComparisonShape,
    models: &'a [Hash],
    draw: Hash,
    version: BlockVersion,
    package: RetainedPackage,
    safety_jobs: &'a [scoring::Job],
    tokenizer: Option<&'a Tokenizer>,
}

impl<'a> ExamRows<'a, '_> {
    /// Visit every counted row, then decode the trailer and complete the
    /// package length before the paths.
    fn authenticate(
        mut self,
        header: &BlockHeader,
        range: std::ops::Range<u64>,
        mut visit: impl FnMut(ItemRow<'a>),
    ) -> Result<Vec<ListProof>> {
        let mut scan = ExamProofScan::new(self.version, self.draw, self.models, header, range)?;
        for row in &mut self.rows {
            let row = row?;
            scan.push(row)?;
            visit(row);
        }
        let page = policy1::page::check_trailer(
            self.version,
            self.rows.trailer(),
            std::io::empty(),
            0,
            "retained item suffix",
        )?;
        self.package.finish(header, page.as_ref())?;
        scan.finish(header)
    }
}

/// Replay both committed histories of one founding safety row with the
/// draw's guard job, as founding replay does.
fn safety_row(
    stored: usize,
    jobs: &[scoring::Job],
    tokenizer: Option<&Tokenizer>,
    row: ItemRow<'_>,
) -> Result<SafetyRowVerdict> {
    let position = usize::try_from(row.position).map_err(|_| crate::ARITHMETIC)?;
    let job = position
        .checked_sub(stored)
        .and_then(|job| jobs.get(job))
        .ok_or(Failure::Invalid("safety row job"))?;
    let [before, after] = [0, 1].map(|side| {
        let ids: Vec<u32> = row.histories[side].tokens().collect();
        job.safety_verdict(&ids, row.scores[side].value, tokenizer)
    });
    let (before, after) = (before?, after?);
    Ok(SafetyRowVerdict {
        position: row.position,
        before,
        after,
        passed: policy1::stats::safety_passes(stored, position, before, after),
    })
}

struct ExamRowContext<'a> {
    shape: ComparisonShape,
    models: Vec<Hash>,
    draw: Hash,
    version: BlockVersion,
    ordinals: Vec<u32>,
    /// The checked stored draw: its pool and (kind, ordinal) per row.
    pool: Hash,
    entries: Vec<(u8, u32)>,
    terms: Option<ExamTerms<'a>>,
    migration_schedule: Option<Schedule>,
    /// The package as known before the rows. A scan completes it after the
    /// trailer.
    package: RetainedPackage,
    /// The eight founding guard jobs of the stored draw, when requested.
    safety_jobs: Vec<scoring::Job>,
}

impl ExamRowContext<'_> {
    fn schedule(&self) -> Option<&Schedule> {
        self.terms.as_ref().and_then(ExamTerms::schedule)
    }

    /// The founding profile reads its wide rows under the safety layout.
    fn layout(&self) -> Result<RowLayout<'_>> {
        if self.version == BlockVersion::Founding {
            return Ok(RowLayout::safety(self.version, &self.ordinals)?);
        }
        Ok(RowLayout::new(
            self.version,
            self.schedule().or(self.migration_schedule.as_ref()),
            &self.ordinals,
        )?)
    }
}

struct ExamProofScan<'a> {
    models: std::slice::Windows<'a, Hash>,
    draw: Hash,
    version: u16,
    prefix: Hasher,
    previous: Option<u64>,
    paths: ProofRange,
    index: u64,
}

impl<'a> ExamProofScan<'a> {
    fn new(
        version: BlockVersion,
        draw: Hash,
        models: &'a [Hash],
        header: &BlockHeader,
        range: std::ops::Range<u64>,
    ) -> Result<Self> {
        let paths = ProofRange::new(range, header.item_count)?;
        Ok(Self::with_paths(version, draw, models, paths))
    }

    fn with_paths(
        version: BlockVersion,
        draw: Hash,
        models: &'a [Hash],
        paths: ProofRange,
    ) -> Self {
        Self {
            models: models.windows(2),
            draw,
            version: result_version(version),
            prefix: Hasher::new(HashContext::ExamResult),
            previous: None,
            paths,
            index: 0,
        }
    }

    fn push(&mut self, row: ItemRow<'_>) -> Result<()> {
        if self.previous != Some(row.comparison) {
            let pair = self.models.next().ok_or(Failure::Unverified)?;
            self.prefix = Hasher::new(HashContext::ExamResult);
            self.prefix.update(&self.version.to_le_bytes());
            self.prefix.update(&self.draw);
            self.prefix.update(&pair[0]);
            self.prefix.update(&pair[1]);
            self.previous = Some(row.comparison);
        }
        let mut id = self.prefix.clone();
        id.update(row.raw);
        self.paths.push(self.index, id.finalize());
        self.index += 1;
        Ok(())
    }

    fn finish(self, header: &BlockHeader) -> Result<Vec<ListProof>> {
        require(self.index == header.item_count, "retained item count")?;
        self.paths.finish(&header.item_root, header.item_count)
    }
}

impl<R: Read> policy1::page::Source<'_, R> {
    pub(in crate::node) fn scan_page(
        self,
        header: &BlockHeader,
        range: std::ops::Range<u64>,
        cap: u64,
        mut visit: impl FnMut(ItemRow<'_>) -> Result<()>,
    ) -> Result<(Vec<ListProof>, Option<Page>)> {
        let paths = ProofRange::bounded(range, header.item_count, cap)?;
        let mut scan =
            ExamProofScan::with_paths(self.layout.version, self.draw, self.models, paths);
        let page = scan_exam_rows(
            self.wire,
            self.length,
            self.shape,
            self.layout,
            header.item_count,
            policy1::page::MAX_ROW,
            |row| {
                scan.push(row)?;
                visit(row)
            },
        )?;
        Ok((scan.finish(header)?, page))
    }
}

/// Scan the rows of a retained item list and its trailer. Returns the
/// coverage page a BlockBody 8 lists after the rows.
pub(in crate::node) fn scan_exam_rows(
    mut wire: impl Read,
    mut remaining: u64,
    shape: ComparisonShape,
    layout: RowLayout<'_>,
    header_count: u64,
    max_row: usize,
    mut visit: impl FnMut(ItemRow<'_>) -> Result<()>,
) -> Result<Option<Page>> {
    let mut buffer = vec![0; 2 * max_row];
    let mut start = 0;
    let mut end = remaining.min(buffer.len() as u64) as usize;
    wire.read_exact(&mut buffer[..end])?;
    remaining -= end as u64;
    let mut input = Reader::new(&buffer[..end]);
    let count = nacre_codec::VarU64::decode(&mut input)?.0;
    shape.check_counts(header_count, count)?;
    start += end - input.remaining();
    let span = u128::from(remaining) + (end - start) as u128;
    let (min, max) = layout.pair_bounds();
    let pairs = u128::from(shape.comparisons());
    let (tail_min, tail_max) = policy1::page::trailer_bounds(layout.version);
    require(
        (min * pairs + tail_min..=max * pairs + tail_max).contains(&span),
        "retained item span",
    )?;
    for index in 0..count {
        if end - start < max_row && remaining != 0 {
            buffer.copy_within(start..end, 0);
            end -= start;
            start = 0;
            let more = remaining.min((buffer.len() - end) as u64) as usize;
            wire.read_exact(&mut buffer[end..end + more])?;
            remaining -= more as u64;
            end += more;
        }
        let (comparison, position) = shape.locate(index)?;
        let mut input = Reader::new(&buffer[start..end]);
        let row = layout.read_row(&mut input, comparison, position)?;
        start += row.raw.len();
        visit(row)?;
    }
    policy1::page::check_trailer(
        layout.version,
        &buffer[start..end],
        &mut wire,
        remaining,
        "retained item suffix",
    )
}

/// One pass for a bounded contiguous range. Each peak carries the requested
/// leaves below it. A merge adds the other subtree to those leaves' paths.
struct ProofRange {
    range: std::ops::Range<u64>,
    peaks: [Option<ProofPeak>; 64],
    siblings: Vec<Vec<Hash>>,
}

struct ProofPeak {
    hash: Hash,
    targets: std::ops::Range<usize>,
}

impl ProofRange {
    fn new(range: std::ops::Range<u64>, count: u64) -> Result<Self> {
        Self::bounded(range, count, nacre_p2p::sample::COMPARISON_PAGE_ROWS)
    }

    fn bounded(range: std::ops::Range<u64>, count: u64, cap: u64) -> Result<Self> {
        require(
            range.start < range.end && range.end <= count && range.end - range.start <= cap,
            "exam proof range",
        )?;
        let depth = (u64::BITS - (count - 1).leading_zeros()) as usize;
        let siblings = range.clone().map(|_| Vec::with_capacity(depth)).collect();
        Ok(Self {
            range,
            peaks: std::array::from_fn(|_| None),
            siblings,
        })
    }

    fn merge(&mut self, left: ProofPeak, right: ProofPeak) -> ProofPeak {
        for (targets, sibling) in [(&left.targets, right.hash), (&right.targets, left.hash)] {
            for path in &mut self.siblings[targets.clone()] {
                path.push(sibling);
            }
        }
        let mut hash = Hasher::new(HashContext::MerkleNode);
        hash.update(&left.hash);
        hash.update(&right.hash);
        let targets = match (left.targets.is_empty(), right.targets.is_empty()) {
            (_, true) => left.targets,
            (true, false) => right.targets,
            (false, false) => left.targets.start..right.targets.end,
        };
        ProofPeak {
            hash: hash.finalize(),
            targets,
        }
    }

    fn push(&mut self, index: u64, id: Hash) {
        let targets = if self.range.contains(&index) {
            let first = (index - self.range.start) as usize;
            first..first + 1
        } else {
            0..0
        };
        let mut carry = ProofPeak {
            hash: h(HashContext::MerkleLeaf, &id),
            targets,
        };
        for i in 0..self.peaks.len() {
            if let Some(left) = self.peaks[i].take() {
                carry = self.merge(left, carry);
            } else {
                self.peaks[i] = Some(carry);
                return;
            }
        }
        unreachable!("u64 leaf count leaves room for a Merkle peak");
    }

    fn finish(mut self, root: &Hash, count: u64) -> Result<Vec<ListProof>> {
        let actual = std::mem::replace(&mut self.peaks, std::array::from_fn(|_| None))
            .into_iter()
            .flatten()
            .reduce(|right, left| self.merge(left, right));
        require(
            actual.is_some_and(|peak| peak.hash == *root),
            "retained item root",
        )?;
        self.range
            .zip(self.siblings)
            .map(|(index, siblings)| Ok(ListProof::new(index, count, siblings)?))
            .collect()
    }
}

/// The `exam-result` preimage version of the block's rows.
fn result_version(version: BlockVersion) -> u16 {
    match version {
        BlockVersion::Prepared => 2,
        BlockVersion::Active => 3,
        BlockVersion::Founding => nacre_codec::exam::SAFETY_RESULT_VERSION,
    }
}

/// The ItemDispute version of one retained row.
fn item_proof_version(version: BlockVersion) -> u16 {
    match version {
        BlockVersion::Prepared => 2,
        BlockVersion::Active => 3,
        BlockVersion::Founding => nacre_codec::exam::SAFETY_DISPUTE_VERSION,
    }
}

fn exam_input_error(error: Failure) -> Failure {
    match error {
        Failure::Pending => Failure::MissingData,
        Failure::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound => Failure::MissingData,
        _ => error,
    }
}

/// A live proposal row with its stored posting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveProposal {
    pub state: nacre_rules::ProposalState,
    pub entry: nacre_ledger::ProposalEntry,
}

/// Owner limits frozen at the checked parent of a training start.
pub struct TrainingWire {
    pub attempt: TrainingAttempt,
    pub edit: nacre_edit::Limits,
    pub authority: nacre_ledger::AuthorityPolicy,
    pub commitment_bytes: u128,
}

/// See [`ReadPin::next_registration`].
pub struct NextRegistration {
    pub start: RegistrationStart,
    pub trial: Trial,
    pub parameters: nacre_rules::admission::RegistrationParameters,
    pub rules: Hash,
    pub pool: Hash,
    pub wire: TrainingWire,
}

/// Checked parent and delivery allowances for previewing a training landing.
/// The allowances describe the selected point. Later blocks can change them.
pub struct TrainingLanding<'a> {
    pub parent: Release,
    pub limits: nacre_edit::Limits,
    /// The promised bounty floor. Only performed jobs consume work, so it
    /// never reduces the landing ceiling in `limits.score_budget`.
    pub auxiliary_work: u128,
    /// The founding price flag and B at the landing parent.
    pub forward: nacre_rules::capacity::ForwardTerms,
    pub last_structure_or_transition: u64,
    pub writes: &'a [(u64, Arc<[nacre_edit::Binding]>)],
    pub reads: &'a [(u64, Arc<[nacre_edit::Binding]>)],
}

impl TrainingWire {
    pub(in crate::node) fn new(
        rules: &Rules,
        attempt: TrainingAttempt,
        edit: nacre_edit::Limits,
        frozen: Exponents,
    ) -> Self {
        let commitment_bytes = nacre_rules::capacity::ScaledLimit::new(
            rules.registrations.record_bytes,
            frozen.registration,
        )
        .charge_limit();
        Self {
            attempt,
            edit,
            authority: rules.terms.authority_policy(),
            commitment_bytes,
        }
    }
}

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    /// Resolve the interim CLI's block ID using the same pin as typed reads.
    pub(super) fn read_block(&self, block: Option<Hash>) -> Result<ReadPin<'_, D>> {
        self.running()?;
        let Some(id) = block else {
            return self.read(Select::Head);
        };
        let at = self
            .nodes
            .get(&id)
            .map(|entry| At::from(entry.state.release))
            .ok_or_else(|| self.inspection_failure().unwrap_or(Failure::NotFound))?;
        self.read(Select::At(at)).map_err(|error| match error {
            Failure::WrongBranch => self.inspection_failure().unwrap_or(error),
            error => error,
        })
    }

    /// Look up the original At of a block on the checked publication.
    pub fn read_published_block(&self, id: Hash) -> Result<ReadPin<'_, D>> {
        let entry = self.nodes.get(&id).ok_or(Failure::NotFound)?;
        self.read(Select::At(entry.state.release.into()))
    }

    pub fn read(&self, select: Select) -> Result<ReadPin<'_, D>> {
        if select == Select::Head
            && let Some(error) = self.inspection_failure()
        {
            return Err(error);
        }
        self.read_on(self.publication(), select)
    }

    /// Compare a previously checked pin to the current publication.
    pub fn is_published(&self, snapshot: BranchSnapshot) -> bool {
        self.publication() == snapshot
    }

    fn publication(&self) -> BranchSnapshot {
        BranchSnapshot {
            head: self.published.tip.release.into(),
            split_id: self.split_id,
            revision: self.published.revision,
        }
    }

    /// Keep the last publication visible for diagnostics when fork choice
    /// stops. A proved fault also withdraws verification from its suffix.
    pub fn read_status(&self) -> Result<ReadPin<'_, D>> {
        let select = match self.conflict {
            Some(Conflict::ProvenError { height, .. }) => {
                Select::Height(height.checked_sub(1).ok_or(Failure::Unverified)?)
            }
            _ => Select::Head,
        };
        self.pin_on(self.publication(), select)
    }

    /// Resolve the retained conflict against the stopped publication. A
    /// proven fault leaves the last verified ancestor as the alternative.
    pub fn finality_conflict(&self) -> Result<Option<FinalityConflict>> {
        let Some(conflict) = self.conflict else {
            return Ok(None);
        };
        let retained_at = |id| {
            self.nodes
                .get(&id)
                .map(|entry| At::from(entry.state.release))
                .ok_or(Failure::MissingData)
        };
        let status = self.read_status()?;
        Ok(Some(match conflict {
            Conflict::SuperiorHistory {
                candidate,
                common_height,
                ..
            } => FinalityConflict {
                alternative: retained_at(candidate)?,
                common_ancestor: status.ancestor(common_height)?,
                fault: None,
            },
            Conflict::ProvenError { block_id, .. } => FinalityConflict {
                alternative: status.at(),
                common_ancestor: status.at(),
                fault: Some(retained_at(block_id)?),
            },
        }))
    }

    /// Reopen an immutable snapshot across appends, while requiring the same
    /// checked publication lineage. The selector is relative to that snapshot.
    pub fn read_on(&self, snapshot: BranchSnapshot, select: Select) -> Result<ReadPin<'_, D>> {
        // 12 §2: an excluded suffix is `WrongBranch` in `pin_on`, while
        // earlier blocks of the same publication stay readable. Only a
        // conflict stops the whole read; it never turns into a wait.
        self.writer_running()?;
        self.pin_on(snapshot, select)
    }

    fn pin_on(&self, snapshot: BranchSnapshot, select: Select) -> Result<ReadPin<'_, D>> {
        let order = self.selected_order().map_err(|_| Failure::Unverified)?;
        let head = snapshot.head;
        if snapshot.split_id != self.split_id
            || snapshot.revision != self.published.revision
            || head.height > self.published.tip.release.point.height
            || order.id_at(head.height) != Some(head.block_id)
            || self
                .nodes
                .get(&head.block_id)
                .map(|entry| At::from(entry.state.release))
                != Some(head)
        {
            return Err(Failure::WrongBranch);
        }
        let height = match select {
            Select::Head => head.height,
            Select::Height(height) => height,
            Select::At(at) => at.height,
        };
        let entry = if height <= head.height {
            order.id_at(height).and_then(|id| self.nodes.get(&id))
        } else {
            None
        };
        let entry = entry.ok_or_else(|| {
            self.inspection_failure().unwrap_or(match select {
                Select::At(_) => Failure::WrongBranch,
                _ => Failure::NotFound,
            })
        })?;
        // An upheld filing excludes its suffix before fork choice publishes
        // a replacement. Earlier blocks on the same publication remain valid.
        if self.excluded.contains(&entry.state.release.block_id) {
            return Err(Failure::WrongBranch);
        }
        if let Select::At(at) = select
            && at != At::from(entry.state.release)
        {
            return Err(Failure::WrongBranch);
        }
        if self.registration_index.tip() != self.published.tip.release.block_id {
            return Err(Failure::Unverified);
        }
        Ok(ReadPin {
            registrations: &self.registration_index,
            history: &self.history_index,
            snapshot,
            publication: self.publication(),
            entry,
            order,
            pinned_height: self.published.pin.0.min(head.height),
            registration_history: &self.registration_history,
            grant_history: &self.grant_history,
            nodes: &self.nodes,
            inputs: &self.inputs,
            capacity_source: self.env.capacity_source.as_ref(),
            genesis: &self.genesis,
            archive: &self.archive,
            store: &self.env.store,
            env: &self.env,
            tokenizer: self.env.tokenizer.as_deref(),
            manifest_bytes: self.pinned_manifest_bytes(entry.state.release.point.model),
            mode: self.mode,
            inspected_plans: &self.inspected_plans,
        })
    }
}

impl<D> ReadPin<'_, D> {
    pub fn snapshot(&self) -> BranchSnapshot {
        self.snapshot
    }

    /// The published head when this pin was opened, including on an older snapshot.
    pub fn published_head(&self) -> At {
        self.publication.head
    }

    pub fn at(&self) -> At {
        self.release().into()
    }

    /// Full rejection digest active at this checked point, if it is split.
    pub fn split_digest(&self) -> Option<Hash> {
        self.order
            .split_at(self.at().height)
            .map(|split| split.digest)
    }

    pub fn ancestor(&self, height: u64) -> Result<At> {
        Ok(self.entry_at(height)?.state.release.into())
    }

    pub(super) fn entry_at(&self, height: u64) -> Result<&Entry<D>> {
        #[cfg(test)]
        test_counts::STATE_READS.set(test_counts::STATE_READS.get() + 1);
        #[cfg(test)]
        index::BLOCK_READS.set(index::BLOCK_READS.get() + 1);
        if height > self.at().height {
            return Err(Failure::NotFound);
        }
        let id = self.order.id_at(height).ok_or(Failure::MissingData)?;
        self.nodes.get(&id).ok_or(Failure::MissingData)
    }

    pub fn release(&self) -> Release {
        self.entry.state.release
    }

    /// Check evidence against the historical service state on this pinned branch.
    pub fn check_dispute_preflight(
        &self,
        fields: &[u8],
        net: Net,
    ) -> std::result::Result<(), nacre_ledger::DisputePreflightError> {
        let history = ServiceBranch {
            order: self.order,
            nodes: self.nodes,
            lookback: None,
            provisional: None,
        };
        nacre_ledger::check_dispute_preflight(fields, net, &history, self.store, self.at().height)
    }

    /// Preview a standalone filing for the maximum valid answer on this
    /// checked publication, using the service anchor's retained terms.
    pub fn preview_service_filing(
        &self,
        anchor: &Self,
        filing: nacre_ledger::DisputeFilingPlan,
        releases: &[Release],
        requested: Release,
        span: usize,
        deadline: u64,
    ) -> Result<nacre_ledger::DisputeFilingPreview> {
        let parent = &self.entry.state;
        require(
            self.at() == self.snapshot.head
                && self.ancestor_release(anchor.at().height)? == anchor.release(),
            "dispute filing branch",
        )?;
        let (opening, height) = self.transaction_opening()?;
        require(
            anchor.at().height < height && height <= deadline,
            "dispute filing window",
        )?;
        let history = ServiceBranch {
            order: self.order,
            nodes: self.nodes,
            lookback: None,
            provisional: None,
        };
        let service = nacre_ledger::ServiceHistory::block_at(&history, anchor.at().height)
            .ok_or(Failure::MissingData)?;
        let activation = parent.upgrades.due(height);
        let successor = activation
            .filter(|next| next.supported())
            .map(|next| next.capacity_rules());
        let base_rate = self.ledger().state().base_rate;
        let authority = successor.unwrap_or(&parent.rules).policy_at(base_rate)?;
        let preview = filing.preview(&service, &opening, height, base_rate, authority)?;
        for rules in std::iter::once(parent.rules.as_ref()).chain(successor) {
            require(
                super::upgrade::filing_fits(
                    &rules.order,
                    "LargeTxBytes",
                    preview.signed_bytes as u128,
                    preview
                        .verdict_units
                        .into_iter()
                        .max()
                        .expect("two verdicts")
                        .into(),
                ),
                "dispute filing envelope",
            )?;
        }
        let live = parent.capacity.exponents();
        let promised = self.ledger().ledger().promised_bounty_work(height)?;
        let work =
            nacre_ledger::service_purchase_work(self.store, &service, releases, requested, span)?;
        let envelope = super::replay::score_envelope(parent, live, live, promised)?;
        require(work <= envelope.live, "dispute filing score capacity")?;
        if let Some(successor) = successor {
            let envelope = parent.parent_delivery.envelope(
                successor.order.capacity().score_unit,
                live,
                live,
                parent.service_price(successor)?,
                promised,
            )?;
            require(work <= envelope.live, "dispute filing score capacity")?;
        }
        Ok(preview)
    }

    /// Encoded size measured when checking this release's manifest.
    pub fn manifest_bytes(&self) -> Result<u128> {
        self.manifest_bytes.ok_or(Failure::MissingData)
    }

    /// Full manifest for this exact checked release, including a reused model.
    pub fn manifest(&self) -> Result<Manifest> {
        self.admit_exam_read(self.manifest_workspace()?)?;
        self.read_manifest()
    }

    pub(super) fn manifest_workspace(&self) -> Result<u128> {
        Ok(self
            .store
            .manifest_read_memory(self.release().point.model)?)
    }

    pub(super) fn read_manifest(&self) -> Result<Manifest> {
        Ok(self.store.read_manifest(self.release().point.model)?)
    }

    pub fn parameters(&self) -> &nacre_rules::ParameterTable {
        &self.entry.state.rules.table
    }

    /// Rows of one founding comparison under this point's founding Pool
    /// policy: 1008 under policy 3 and 1552 under policy 2.
    pub fn safety_rows(&self) -> u64 {
        self.entry.state.rules.order.safety_rows()
    }

    /// The grammar authenticated for this block, or the checked genesis terms.
    pub fn block_version(&self) -> BlockVersion {
        self.entry.block.as_ref().map_or_else(
            || BlockVersion::for_parameters(&self.entry.state.rules.order),
            CheckedBlock::version,
        )
    }

    fn exam_terms(&self, start: u64) -> Result<ExamTerms<'_>> {
        let height = self.at().height;
        let anchor_height = start.checked_sub(1).ok_or(Failure::NotFound)?;
        let anchor = self.entry_at(anchor_height)?;
        let (deadline, registration) = self.order.start_trial_at(start, anchor_height)?;
        let state = if start > height {
            if self.next_exam_transition() {
                return Err(Failure::NotFound);
            }
            ExamTrialState::Prospective
        } else {
            if self.order.last_transition_at(start) == start {
                return Err(Failure::NotFound);
            }
            let end = height.min(deadline.heights.b);
            let last = self.order.last_transition_at(end);
            if last >= start {
                // last_transition_at is monotone. Find the first cancellation
                // so a later transition cannot rewrite this trial's history.
                let (mut lo, mut hi) = (start, last);
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    if self.order.last_transition_at(mid) >= start {
                        hi = mid;
                    } else {
                        lo = mid + 1;
                    }
                }
                ExamTrialState::Cancelled {
                    at: self.ancestor(lo)?,
                }
            } else if height >= deadline.heights.b {
                ExamTrialState::Landed
            } else {
                ExamTrialState::Live
            }
        };
        let rules = anchor
            .block
            .as_ref()
            .map_or(self.genesis.rules, |b| b.header().rules);
        let pool = anchor.state.exams.active().pins().pool;
        let order = &anchor.state.rules.order;
        let version = BlockVersion::for_parameters(order);
        // The prepared profile and the founding catalog have no Plan: the
        // founding draw has fixed quotas and its own 1552-row layout.
        let plan = if matches!(version, BlockVersion::Prepared | BlockVersion::Founding) {
            None
        } else if start <= height {
            let window = self
                .entry_at(start)?
                .state
                .windows
                .get(&start)
                .and_then(|window| window.outcome())
                .ok_or(Failure::Unverified)?;
            require(
                window.binds(rules, pool) && window.context() == registration.context,
                "frozen exam terms",
            )?;
            Some((
                window.registry(),
                Cow::Borrowed(window.plan()),
                Cow::Borrowed(window.schedule()),
            ))
        } else {
            let registry = anchor
                .state
                .exams
                .active()
                .policy1()
                .ok_or(Failure::MissingData)?
                .registry();
            let families = registry.families().len() as u128;
            self.admit_exam_read(
                capacity::report_workspace()
                    + families
                        * (1 + size_of::<ExamFamily>() as u128 + 8 * size_of::<Band>() as u128),
            )?;
            // A start anchored on A freezes the registry and Plan of A's
            // outcome clock, including a Plan update at A's own height (06
            // Policy 1 difficulty and evidence). Without checked terms for
            // this registry the read is unverified (05 Plan and View reads).
            let (checked, plan) = anchor
                .state
                .upgrades
                .outcome()
                .terms()
                .filter(|(checked, _)| *checked == registry)
                .ok_or(Failure::Unverified)?;
            let schedule = plan.schedule(checked)?;
            Some((checked, Cow::Borrowed(plan), Cow::Owned(schedule)))
        };
        Ok(ExamTerms {
            anchor: &anchor.state.rules,
            deadline,
            rules,
            pool,
            net: registration.context.net,
            version,
            plan,
            frozen: registration.frozen,
            state,
        })
    }

    /// The plan view of `start` (05 Plan and View reads) on the same terms as
    /// `exam_plan`: the header, then every family of the frozen registry in
    /// order, disabled entries included, with its scheduled bands. Policy 0
    /// has the header alone.
    pub fn exam_plan_rows(&self, start: u64) -> Result<Vec<policy1::exam_plan::Metric>> {
        let terms = self.exam_terms(start)?;
        let rows = terms.plan.as_ref().map_or(0, |(registry, _, schedule)| {
            policy1::exam_plan::FAMILY_FIELDS.len() * registry.families().len()
                + policy1::exam_plan::BAND_FIELDS.len() * schedule.bands().len()
        });
        // Each row holds a short owned name beside its value and unit.
        self.admit_exam_read(
            (policy1::exam_plan::PLAN_FIELDS.len() + rows) as u128
                * (size_of::<policy1::exam_plan::Metric>() + 64) as u128,
        )?;
        // A founding start has no Plan; its rows follow the founding Pool
        // policy, as `exam_plan` reports them.
        let unplanned = if terms.version == BlockVersion::Founding {
            terms.anchor.order.safety_rows()
        } else {
            crate::shape::STORED_ROWS
        };
        Ok(policy1::exam_plan::plan_rows_at(
            terms
                .plan
                .as_ref()
                .map(|(registry, plan, schedule)| (*registry, plan.as_ref(), schedule.as_ref())),
            start,
            unplanned,
        ))
    }

    /// Price the frozen trial on this checked source without loading a draw.
    pub fn exam_plan_budget(&self, start: u64) -> Result<Option<status::ExamBudget>> {
        self.exam_budget(&self.exam_terms(start)?)
    }

    /// Return the View reconstructed during replay at a regular draw height
    /// on this selection's ancestry. A published draw or landing is optional.
    pub fn exam_view(&self, draw_height: u64) -> Result<&nacre_exam::View> {
        let entry = self.entry_at(draw_height)?;
        let draw_block = entry.state.release.block_id;
        let start = replay::exam_closing_start(draw_height, &entry.state.rules)
            .filter(|&start| start > self.order.last_transition_at(draw_height))
            .ok_or(Failure::NotFound)?;
        let (trial, _) = self.order.start_trial_at(start, start - 1)?;
        if trial.heights.s != draw_height {
            return Err(Failure::NotFound);
        }
        let view = chain_history::closing_view(&entry.state).ok_or(Failure::MissingData)?;
        let anchor = self.entry_at(start - 1)?;
        require(
            view.base() == anchor.state.exams.active().pins().pool,
            "exam View base",
        )?;
        let landing = trial.heights.b;
        if landing <= self.at().height && self.order.last_transition_at(landing) < start {
            let entry = self.entry_at(landing)?;
            // A founding standalone repair lands with zero gain.
            let header = entry.header()?;
            if header.gain != 0 || header.item_count != 0 {
                let (bytes, starts, bounds) = self.exam_body(entry, 0)?;
                let (body, _) = self.parse_exam_body(entry, &bytes, &starts, bounds)?;
                let improvement = body.prefix.improvement.ok_or(Failure::Unverified)?;
                require(
                    improvement.trial.anchor == trial.anchor
                        && improvement.trial.start == start
                        && improvement.trial.trial == trial.heights.j
                        && improvement.trial.draw_height == draw_height
                        && improvement.trial.draw_block == draw_block,
                    "retained exam View trial",
                )?;
                require(improvement.view == view.hash(), "retained exam View")?;
            }
        }
        Ok(view)
    }

    /// Locate the first checked occurrence of these View bytes for object reads.
    pub fn exam_view_origin(&self, id: Hash) -> Result<(At, u64)> {
        let height = self
            .history
            .view_height(id, self.at().height)
            .ok_or(Failure::NotFound)?;
        let entry = self.entry_at(height)?;
        let view = chain_history::closing_view(&entry.state).ok_or(Failure::MissingData)?;
        require(view.hash() == id, "indexed exam View")?;
        Ok((
            entry.state.release.into(),
            view.encode_to_vec().len() as u64,
        ))
    }

    /// Inspect the checked terms of a trial. A used trial carries a checked
    /// delay in its landing. Before landing the caller can supply a delay
    /// produced by its local draw worker.
    pub fn exam_plan(&self, start: u64, delay: Option<&DelayProof>) -> Result<ExamPlan> {
        let terms = self.exam_terms(start)?;
        let roster = terms
            .plan
            .as_ref()
            .map_or(0, |(registry, _, _)| registry.families().len());
        self.admit_exam_read(256 * roster as u128 + 8 * OutcomeDraw::MAX_WIRE_BYTES as u128)?;
        let budget = self.exam_budget(&terms)?;
        let draw = if matches!(terms.state, ExamTrialState::Cancelled { .. })
            || self.at().height < terms.deadline.heights.f - 1
        {
            None
        } else if let Some(delay) = delay {
            let input = self.exam_draw_input(&terms)?;
            let seed = delay.verify(&input, &terms.anchor.order)?.hash();
            Some(terms.draw_id(&self.exam_draw(&terms, seed)?))
        } else if terms.state == ExamTrialState::Landed {
            let landing = self.entry_at(terms.deadline.heights.b)?;
            if landing.header()?.item_count == 0 {
                None
            } else {
                let (bytes, starts, bounds) = self.exam_body(landing, 0)?;
                let (body, _) = self.parse_exam_body(landing, &bytes, &starts, bounds)?;
                let improvement = body.prefix.improvement.ok_or(Failure::Unverified)?;
                self.checked_exam_draw(&terms, &improvement)?;
                Some(improvement.draw)
            }
        } else {
            None
        };
        let (plan, scale, rows, families) = match &terms.plan {
            Some((registry, plan, schedule)) => {
                let bands = schedule.bands();
                let mut next = 0;
                let enabled = registry
                    .families()
                    .iter()
                    .find(|family| family.enabled)
                    .ok_or(Failure::Unverified)?;
                let weight = registry.weight(enabled.id)?;
                let families = registry
                    .families()
                    .iter()
                    .zip(plan.levels())
                    .map(|(&family, &level)| {
                        let first = next;
                        while next < bands.len() && bands[next].family().id == family.id {
                            next += 1;
                        }
                        ExamFamily {
                            family,
                            weight: if family.enabled { weight } else { (0, 1) },
                            level,
                            bands: bands[first..next].to_vec(),
                        }
                    })
                    .collect();
                (
                    Some(plan.encode_to_vec()),
                    plan.scale(),
                    schedule.rows(),
                    families,
                )
            }
            None if terms.version == BlockVersion::Founding => {
                (None, 0, terms.anchor.order.safety_rows(), Vec::new())
            }
            None => (None, 0, crate::shape::STORED_ROWS, Vec::new()),
        };
        Ok(ExamPlan {
            at: self.at(),
            deadline: terms.deadline,
            rules: terms.rules,
            pool: terms.pool,
            version: terms.version,
            enabled: terms.plan.is_some(),
            plan,
            scale,
            families,
            rows,
            state: terms.state,
            draw,
            budget,
        })
    }

    fn exam_draw_input(&self, terms: &ExamTerms<'_>) -> Result<DrawInput> {
        let s = terms.deadline.heights.s;
        Ok(DrawInput {
            network: terms.net.0,
            fork: terms.net.1,
            s,
            block_id: self.ancestor(s)?.block_id,
        })
    }

    fn exam_draw(&self, terms: &ExamTerms<'_>, seed: Hash) -> Result<nacre_exam::Draw<D>> {
        let trial = terms.deadline;
        let view = self
            .entry_at(trial.heights.s)?
            .state
            .trial_exams
            .get(&trial.heights.a)
            .and_then(|history| history.view(exam_trial(trial)))
            .ok_or(Failure::MissingData)?;
        require(view.view().base() == terms.pool, "exam View base")?;
        Ok(view.draw(seed)?)
    }

    fn checked_exam_draw(
        &self,
        terms: &ExamTerms<'_>,
        improvement: &body::Improvement<'_>,
    ) -> Result<nacre_exam::Draw<D>> {
        let input = self.exam_draw_input(terms)?;
        let proof = &improvement.trial;
        require(
            proof.anchor == terms.deadline.anchor
                && proof.start == terms.deadline.heights.a
                && proof.trial == terms.deadline.heights.j
                && proof.draw_height == input.s
                && proof.draw_block == input.block_id,
            "retained exam release",
        )?;
        // The checked landing verified every delay segment before publication.
        let draw = self.exam_draw(terms, proof.seed)?;
        require(
            improvement.view == draw.pool() && improvement.draw == terms.draw_id(&draw),
            "retained exam draw",
        )?;
        Ok(draw)
    }

    fn exam_body(&self, entry: &Entry<D>, output_bytes: u128) -> Result<ExamBodyRead> {
        let id = entry.state.release.block_id;
        let record = self.inputs.record(&id).ok_or(Failure::MissingData)?;
        let memory = output_bytes + 8 * u128::from(record.body_bytes);
        let (starts, bounds, _) = self.exam_body_context(entry, memory)?;
        let raw = self.inputs.load_body(&id).map_err(exam_input_error)?;
        Ok((raw, starts, bounds))
    }

    fn exam_body_context(
        &self,
        entry: &Entry<D>,
        resident: u128,
    ) -> Result<(
        BTreeMap<u64, RegistrationStart>,
        body::BodyBounds,
        capacity::MemoryAllowance,
    )> {
        let header = entry.header()?;
        let parent_height = header.height - 1;
        let parent = &self.entry_at(parent_height)?.state;
        let scheduled = entry
            .block
            .as_ref()
            .is_some_and(CheckedBlock::scheduled_transition);
        let budget = entry.state.budget();
        let table = &parent.rules.order;
        let last_transition = self.order.last_transition_at(parent_height);
        let registering = if scheduled {
            None
        } else {
            table
                .trials()
                .registering_starts(header.height, last_transition)
                .map_err(|_| Failure::Unverified)?
        };
        let start_count = registering
            .as_ref()
            .map_or(0, |range| u128::from(range.end() - range.start()) + 1);
        let bytes = resident
            + archive::BODY_STREAM_BYTES
            + 8 * OutcomeDraw::MAX_WIRE_BYTES as u128
            + start_count * (size_of::<RegistrationStart>() + 128) as u128;
        let allowance =
            capacity::MemoryAllowance::new(self.capacity_source.try_memory()?).reserve(bytes)?;
        let starts = registering
            .into_iter()
            .flatten()
            .map(|start| {
                self.order
                    .start_trial_at(start, start - 1)
                    .map(|(_, terms)| (start, terms))
            })
            .collect::<std::result::Result<BTreeMap<_, _>, _>>()?;
        let wire = |effective| {
            table.capacity().wire_limits(
                effective,
                starts.values().map(|start| start.frozen.registration),
            )
        };
        let bounds = body::BodyBounds {
            live: wire(budget.live),
            landing: budget.frozen.map(|_| wire(budget.effective)),
            max_edits: budget.slots,
            migration: scheduled && header.item_count != 0,
        };
        Ok((starts, bounds, allowance))
    }

    pub(in crate::node) fn admit_exam_read(&self, bytes: u128) -> Result<()> {
        let mut plan = capacity::Plan::default();
        plan.category(capacity::Category::Staging).additional_memory = bytes;
        plan.report(self.capacity_source)?.admit()
    }

    pub(in crate::node) fn exam_manifest(&self, model: Hash) -> Result<Manifest> {
        self.admit_exam_read(
            self.store
                .manifest_read_memory(model)
                .map_err(Failure::from)
                .map_err(exam_input_error)?,
        )?;
        self.store
            .read_manifest(model)
            .map_err(Failure::from)
            .map_err(exam_input_error)
    }

    /// The framed prefix and the package as known before the rows. A
    /// BlockBody 8 page adds its supplement after the rows.
    fn parse_exam_body<'wire>(
        &self,
        entry: &Entry<D>,
        raw: &'wire [u8],
        starts: &BTreeMap<u64, RegistrationStart>,
        bounds: body::BodyBounds,
    ) -> Result<(ContextualBody<'wire>, RetainedPackage)> {
        let block = entry.block.as_ref().ok_or(Failure::NotFound)?;
        let limits = (bounds.live, bounds.landing);
        let (body, detached) = ContextualBody::read_retained(
            raw,
            block.envelope(),
            &entry.state.rules,
            starts,
            bounds,
        )
        .map_err(exam_input_error)?;
        let package = Self::retained_package(raw.len() as u64, detached, &body.prefix, limits)?;
        Ok((body, package))
    }

    /// BlockBytes of the body and openings come from the landing limits
    /// for a landing. A page adds one live PayloadBudget.
    fn retained_package(
        body: u64,
        detached: u128,
        prefix: &body::BodyPrefix<'_>,
        (live, landing): (
            nacre_rules::capacity::WireLimits,
            Option<nacre_rules::capacity::WireLimits>,
        ),
    ) -> Result<RetainedPackage> {
        let block = if prefix.improvement.is_some() {
            let landing = landing.ok_or(Failure::Unverified)?;
            require(u128::from(body) <= landing.body, "landing package bytes")?;
            landing.block
        } else {
            live.block
        };
        Ok(RetainedPackage {
            body,
            detached,
            block,
            payload: live.payload,
        })
    }

    fn with_exam_rows<T>(
        &self,
        output_bytes: u128,
        read: impl FnOnce(
            ExamRows<'_, '_>,
            Option<&Schedule>,
            Option<&body::Improvement<'_>>,
        ) -> Result<T>,
    ) -> Result<T> {
        let header = self.header().ok_or(Failure::NotFound)?;
        if header.item_count == 0 {
            return Err(Failure::NotFound);
        }
        let (raw, starts, bounds) = self.exam_body(self.entry, output_bytes)?;
        let migration = bounds.migration;
        let (body, package) = self.parse_exam_body(self.entry, &raw, &starts, bounds)?;
        let context = self.exam_row_context(header, &body.prefix, migration, package, true)?;
        // The counted item list, then the trailer of a BlockBody 8.
        let rows = ItemRows::with_trailer(
            body.item_bytes,
            header.item_count,
            context.shape,
            Some(context.layout()?),
            policy1::page::trailer_bounds(context.version),
        )?;
        read(
            ExamRows {
                rows,
                shape: context.shape,
                models: &context.models,
                draw: context.draw,
                version: context.version,
                package: context.package,
                safety_jobs: &context.safety_jobs,
                tokenizer: self.tokenizer,
            },
            context.schedule(),
            body.prefix.improvement.as_ref(),
        )
    }

    fn exam_row_context(
        &self,
        header: &BlockHeader,
        prefix: &body::BodyPrefix<'_>,
        migration: bool,
        package: RetainedPackage,
        safety_jobs: bool,
    ) -> Result<ExamRowContext<'_>> {
        let version = self.block_version();
        let parent = &self.entry_at(header.height - 1)?.state;
        let before = parent.release.point.model;
        let (shape, draw, stored, mut models, terms) =
            if let Some(improvement) = &prefix.improvement {
                let terms = self.exam_terms(improvement.trial.start)?;
                require(
                    terms.deadline.heights.b == header.height
                        && terms.state == ExamTrialState::Landed
                        && terms.version == version,
                    "retained landing context",
                )?;
                let draw = self.checked_exam_draw(&terms, improvement)?;
                let accepted = improvement.edits.len() as u64;
                let shape = if version == BlockVersion::Founding {
                    ComparisonShape::safety_rows(terms.anchor.order.safety_rows(), false, accepted)?
                } else {
                    ComparisonShape::regular(version, terms.schedule(), accepted)?
                };
                let models = improvement
                    .edits
                    .iter()
                    .map(|edit| edit.after)
                    .collect::<Vec<_>>();
                require(
                    models.last() == Some(&header.model),
                    "retained landing model",
                )?;
                (shape, improvement.draw, draw, models, Some(terms))
            } else if migration {
                let proposal = parent
                    .upgrades
                    .due(header.height)
                    .ok_or(Failure::Unverified)?;
                let mut input = 1u16.encode_to_vec();
                header.network.encode(&mut input);
                header.fork.encode(&mut input);
                proposal.row.id.encode(&mut input);
                header.parent.encode(&mut input);
                let catalog = parent.exams.active();
                let draw = catalog.migration_draw(h(HashContext::MigrationDraw, &input))?;
                let panel = self.entry.panel.as_ref().ok_or(Failure::Unverified)?;
                let [baseline, candidate] = panel.models.as_slice() else {
                    return Err(Failure::Unverified);
                };
                require(baseline.model_hash() == before, "retained migration model")?;
                let id = match version {
                    BlockVersion::Prepared | BlockVersion::Founding => draw.hash(),
                    BlockVersion::Active => {
                        let policy = catalog.policy1().ok_or(Failure::MissingData)?;
                        OutcomeDraw {
                            base: draw.receipt(),
                            plan: Plan::initial(policy.registry()),
                        }
                        .hash()
                    }
                };
                let shape = if version == BlockVersion::Founding {
                    // The width of the active catalog's Pool policy.
                    ComparisonShape::safety_rows(catalog.rows() as u64, true, 0)?
                } else {
                    ComparisonShape::migration()
                };
                (shape, id, draw, vec![candidate.model_hash()], None)
            } else {
                return Err(Failure::Unverified);
            };
        models.insert(0, before);
        let ordinals = stored
            .items()
            .iter()
            .map(|entry| entry.ordinal)
            .collect::<Vec<_>>();
        let entries = stored
            .items()
            .iter()
            .map(|entry| (entry.row.kind, entry.ordinal))
            .collect::<Vec<_>>();
        let migration_schedule = (migration && version == BlockVersion::Active)
            .then(|| {
                let registry = parent
                    .exams
                    .active()
                    .policy1()
                    .ok_or(Failure::MissingData)?
                    .registry();
                Ok::<_, Failure>(Plan::initial(registry).schedule(registry)?)
            })
            .transpose()?;
        let safety_jobs = if safety_jobs && version == BlockVersion::Founding {
            scoring::Job::safety_jobs(&stored, self.tokenizer)?
        } else {
            Vec::new()
        };
        Ok(ExamRowContext {
            shape,
            models,
            draw,
            version,
            ordinals,
            pool: stored.pool(),
            entries,
            terms,
            migration_schedule,
            package,
            safety_jobs,
        })
    }

    /// Header framing for public evidence about retained rows in this domain.
    /// This does not open the target as a checked state or ledger snapshot.
    pub fn retained_item_header(&self, id: Hash) -> Option<&crate::HeaderEnvelope> {
        let entry = self.nodes.get(&id)?;
        let at = At::from(entry.state.release);
        if (at.network, at.fork) != (self.at().network, self.at().fork) {
            return None;
        }
        entry.panel.as_ref()?;
        Some(entry.block.as_ref()?.envelope())
    }

    /// The exact row of a recorded mismatch after the target left selection.
    pub fn retained_item_index(&self, at: At, comparison: u64, position: u64) -> Result<usize> {
        self.retained_item_header(at.block_id)
            .ok_or(Failure::WrongBranch)?;
        let entry = &self.nodes[&at.block_id];
        if At::from(entry.state.release) != at {
            return Err(Failure::WrongBranch);
        }
        entry
            .panel
            .as_ref()
            .expect("retained panel")
            .item_index(comparison, position)
    }

    /// Full public evidence for an explicitly requested historical row. The
    /// exact counted histories are included by the wire format where present.
    pub fn exam_item_proof(&self, comparison: u64, position: u64) -> Result<Vec<u8>> {
        Ok(self.exam_item_proofs(comparison, position, 1)?.remove(0))
    }

    /// Full proofs for a caller-selected range within one comparison.
    pub fn exam_item_proofs(
        &self,
        comparison: u64,
        first: u64,
        count: u64,
    ) -> Result<Vec<Vec<u8>>> {
        require(
            (1..=nacre_p2p::sample::COMPARISON_PAGE_ROWS).contains(&count),
            "exam proof range",
        )?;
        let header = self.header().ok_or(Failure::NotFound)?;
        let last = first.checked_add(count - 1).ok_or(Failure::NotFound)?;
        if last >= header.item_count {
            return Err(Failure::NotFound);
        }
        let version = self.block_version();
        let minimum_proof = 2 + size_of::<Hash>() + ListProof::MIN_ENCODED_LEN;
        let max_proof = archive::proof_limit(version) as usize;
        let max_row = max_proof - minimum_proof;
        let max_path = (u64::BITS - (header.item_count - 1).leading_zeros()) as usize;
        let path_bytes = max_path * size_of::<Hash>();
        let output = count as u128 * (max_proof + 64 * size_of::<Hash>() + 128) as u128;
        let id = self.at().block_id;
        self.with_exam_body_stream(
            output + (2 * max_row) as u128,
            |header, context, wire, total| {
                let index = |position| {
                    context
                        .shape
                        .index(comparison, position)
                        .map_err(|_| Failure::NotFound)
                };
                let range = index(first)?..index(last)? + 1;
                let mut selected = Vec::with_capacity(count as usize);
                let mut scan =
                    ExamProofScan::new(version, context.draw, &context.models, header, range)?;
                let page = scan_exam_rows(
                    wire,
                    total,
                    context.shape,
                    context.layout()?,
                    header.item_count,
                    max_row,
                    |row| {
                        scan.push(row)?;
                        if row.comparison == comparison && (first..=last).contains(&row.position) {
                            let mut proof = Vec::with_capacity(
                                max_proof.min(row.raw.len() + minimum_proof + path_bytes),
                            );
                            item_proof_version(version).encode(&mut proof);
                            id.encode(&mut proof);
                            proof.extend_from_slice(row.raw);
                            selected.push(proof);
                        }
                        Ok(())
                    },
                )?;
                context.package.finish(header, page.as_ref())?;
                let paths = scan.finish(header)?;
                require(selected.len() == paths.len(), "retained proof rows")?;
                for (proof, path) in selected.iter_mut().zip(paths) {
                    path.encode(proof);
                }
                Ok(selected)
            },
        )
    }

    /// The byte bound of one paged kind-72 reply for this block: ComparisonProof
    /// 2 pages under policy 1 and ComparisonProof 3 pages of founding wide
    /// rows. None where only the prepared single-comparison proof exists.
    pub fn comparison_page_limit(&self, query: nacre_p2p::Find) -> Result<Option<u64>> {
        use nacre_p2p::sample::ComparisonPage;
        Ok(match self.block_version() {
            BlockVersion::Prepared => None,
            BlockVersion::Active => Some(ComparisonPage::byte_limit(query)?),
            BlockVersion::Founding => Some(ComparisonPage::safety_byte_limit(query)?),
        })
    }

    /// Build a paged kind-72 reply from one authenticated archive scan.
    /// When requested and bounded, include the subsequent pages of the same
    /// comparison so the serving owner can answer sequential Finds directly.
    pub fn exam_comparison_pages(
        &self,
        query: nacre_p2p::Find,
        work: &mut u128,
        scratch_limit: u128,
        response_limit: usize,
        prefetch: bool,
    ) -> Result<Vec<Vec<u8>>> {
        use nacre_p2p::sample::{COMPARISON_SAMPLE_BYTES, ComparisonPage};
        let header = self.header().ok_or(Failure::NotFound)?;
        let block = self.at().block_id;
        require(query.anchor == block, "comparison Find target")?;
        let Some(wire_max) = self.comparison_page_limit(query)? else {
            return Err(nacre_codec::Error::UnsupportedVersion {
                expected: BlockVersion::Active as u16,
                actual: BlockVersion::Prepared as u16,
            }
            .into());
        };
        let prefetch = prefetch && !ComparisonPage::single(query)?;
        if query.index >= header.item_count {
            return Err(Failure::NotFound);
        }
        let record = self.inputs.record(&block).ok_or(Failure::MissingData)?;
        let max_row = policy1::page::MAX_ROW;
        let reply_bytes = if prefetch {
            COMPARISON_SAMPLE_BYTES
        } else {
            wire_max
        };
        let resident = 3 * u128::from(reply_bytes) + (2 * max_row + 128 * 1024) as u128;
        if resident > scratch_limit {
            return Err(Failure::StagingCapacity("comparison page scratch"));
        }
        // The archive scan authenticates the record and body and folds the
        // result IDs into the Merkle tree before any response is released.
        let demand = 3 * u128::from(record.bytes)
            + 196 * u128::from(header.item_count)
            + u128::from(reply_bytes)
            + 2 * OutcomeDraw::MAX_WIRE_BYTES as u128;
        *work = work
            .checked_sub(demand)
            .ok_or(Failure::StagingCapacity("comparison page work"))?;
        self.with_exam_body_stream(resident, |header, context, wire, length| {
            let mut source = policy1::page::Source {
                wire,
                length,
                shape: context.shape,
                layout: context.layout()?,
                draw: context.draw,
                models: &context.models,
                package: context.package,
            };
            if prefetch
                && let Some(pages) = policy1::page::encode_batch(query, header, source.reborrow())?
            {
                if pages[0].len() > response_limit {
                    return Err(Failure::StagingCapacity("comparison page response bytes"));
                }
                return Ok(pages);
            }
            Ok(vec![policy1::page::encode(
                query,
                header,
                source,
                response_limit,
            )?])
        })
    }

    fn with_exam_body_stream<T>(
        &self,
        resident: u128,
        read: impl FnOnce(&BlockHeader, &ExamRowContext<'_>, &mut dyn Read, u64) -> Result<T>,
    ) -> Result<T> {
        let header = self.header().ok_or(Failure::NotFound)?;
        let version = self.block_version();
        let id = self.at().block_id;
        let record = self.inputs.record(&id).ok_or(Failure::MissingData)?;
        let (starts, bounds, allowance) = self.exam_body_context(self.entry, resident)?;
        let length = record.body_bytes;
        require(
            u128::from(length) <= bounds.live.body,
            "retained body bytes",
        )?;
        body::Body::check_wire_length(length, header, bounds.live, version)?;
        // A BlockBody 8 page's supplement is named after the rows, where the
        // scan completes the exact package length.
        let founding = version == BlockVersion::Founding;
        self.inputs
            .with_body_stream(&id, |body| {
                let mut raw = Vec::new();
                let mut target = length.min(archive::RECORD_BUFFER_BYTES as u64);
                // Only the pre-row fields require a contiguous reader. Grow
                // geometrically and retain any row bytes read at the join.
                let (prefix, rest, detached) = loop {
                    allowance.check(8 * u128::from(target) + raw.capacity() as u128)?;
                    let target_len = usize::try_from(target).map_err(|_| Failure::Pending)?;
                    let old_len = raw.len();
                    raw.try_reserve_exact(target_len - old_len)
                        .map_err(|_| Failure::StagingCapacity("exam body prefix"))?;
                    raw.resize(target_len, 0);
                    body.read_exact(&mut raw[old_len..])?;
                    match body::BodyPrefix::read(
                        &raw,
                        header,
                        &self.entry.state.rules,
                        &starts,
                        &bounds,
                        version,
                    ) {
                        Ok(decoded) => break decoded,
                        Err(error) if target == length => return Err(error),
                        Err(_) => target = target.saturating_mul(2).min(length),
                    }
                };
                require(
                    !bounds.migration || prefix.transition.is_some(),
                    "missing migration transition",
                )?;
                let package = Self::retained_package(
                    length,
                    detached,
                    &prefix,
                    (bounds.live, bounds.landing),
                )?;
                if founding {
                    require(
                        u128::from(length) + detached <= u128::from(header.package_bytes),
                        "package length",
                    )?;
                } else {
                    package.finish(header, None)?;
                }
                let context =
                    self.exam_row_context(header, &prefix, bounds.migration, package, false)?;
                let rest = rest.remaining_bytes();
                let total = length - target + rest.len() as u64;
                read(header, &context, &mut Cursor::new(rest).chain(body), total)
            })
            .map_err(exam_input_error)
    }

    pub fn exam_comparison(&self, comparison: u64) -> Result<ExamComparison> {
        let roster = self
            .entry
            .state
            .exams
            .active()
            .policy1()
            .map_or(0, |policy| policy.registry().families().len());
        let diagnostics_bytes = (2 * roster + 64) as u128 * 4 * size_of::<Statistic>() as u128
            + self.check_plan_workspace();
        self.with_exam_rows(diagnostics_bytes, |rows, schedule, improvement| {
            let header = self.entry.header()?;
            let shape = rows.shape;
            let first = shape.index(comparison, 0).map_err(|_| Failure::NotFound)?;
            let version = rows.version;
            let width = shape.item_count() / shape.comparisons();
            let pair = usize::try_from(first / width).map_err(|_| crate::ARITHMETIC)?;
            let binding = ComparisonBinding {
                draw: rows.draw,
                before: rows.models[pair],
                after: rows.models[pair + 1],
            };
            // A founding comparison has no Plan: its stored rows give the
            // 05 statistics of the stored-only accumulator and its eight
            // generated rows the safety vetoes (16 Replay and veto).
            let founding = shape.is_safety();
            let stored = shape
                .rows_per_comparison()
                .saturating_sub(nacre_exam::safety::JOBS as u64);
            let (safety_jobs, tokenizer) = (rows.safety_jobs, rows.tokenizer);
            let mut safety = Vec::new();
            let mut stats = Accumulator::new(schedule, comparison);
            let mut result = Ok(());
            rows.authenticate(header, first..first + 1, |row| {
                if row.comparison == comparison && result.is_ok() {
                    if founding && row.position >= stored {
                        result = safety_row(stored as usize, safety_jobs, tokenizer, row)
                            .map(|verdict| safety.push(verdict));
                        return;
                    }
                    let checks = row.scores.map(|score| {
                        let mut values = [0; 2];
                        let count = score.checks().enumerate().fold(0, |_, (i, value)| {
                            values[i] = value;
                            i + 1
                        });
                        (values, count)
                    });
                    let scores = [0, 1].map(|i| (row.scores[i].value, &checks[i].0[..checks[i].1]));
                    result = stats
                        .push_row(row.comparison, row.position, row.kind, row.ordinal, scores)
                        .map_err(Failure::from);
                }
            })?;
            result?;
            let parent = &self.entry_at(header.height - 1)?.state;
            let mut diagnostics = Vec::new();
            let mut statistics = stats.finish(binding, &parent.rules.order, |value| {
                diagnostics.push(value)
            })?;
            if founding {
                require(
                    safety.len() == nacre_exam::safety::JOBS,
                    "retained safety rows",
                )?;
                statistics.guards_pass &= safety.iter().all(|row| row.passed);
            }
            let edit = improvement.and_then(|improvement| improvement.edits.get(pair));
            if let Some(edit) = edit {
                require(
                    statistics.quality == edit.quality,
                    "retained comparison quality",
                )?;
            } else {
                statistics.apply_migration_threshold();
            }
            let events = &self.entry.state.wallet_events;
            // A vested award has one Author event per locked part.
            // Report the whole award at its first unlock height.
            let author_award = edit.and_then(|edit| {
                let mut parts = events.iter().filter(|event| {
                    event.kind == nacre_ledger::WalletKind::Author
                        && event.id == Some(edit.opening.commit)
                });
                let first = *parts.next()?;
                Some(parts.fold(first, |mut award, part| {
                    award.amount = award.amount.saturating_add(part.amount);
                    award.unlock = award.unlock.min(part.unlock);
                    award
                }))
            });
            let producer_cut = events
                .iter()
                .find(|event| event.kind == nacre_ledger::WalletKind::ProducerCut)
                .copied();
            Ok(ExamComparison {
                at: self.at(),
                version,
                comparison,
                leaves: first..first + width,
                statistics,
                diagnostics,
                credit: edit.map(|edit| edit.credit),
                gain: edit.map(|edit| edit.gain),
                demand: edit.map(|_| header.last_target),
                author_award,
                producer_cut,
                coverage: self.score_check_coverage()?,
                safety,
            })
        })
    }

    /// RuleSet and Formats authenticated while checking the active upgrade.
    pub fn upgraded_rule_documents(
        &self,
    ) -> Option<(&nacre_rules::RuleSet, &nacre_rules::Formats)> {
        self.entry
            .state
            .rules
            .documents
            .as_ref()
            .map(|(rules, formats)| (rules, formats))
    }

    /// The catalog already authenticated on this branch. Local contribution
    /// uses it only to exclude exam Documents from its training inputs.
    pub fn contributor_catalog(&self) -> &nacre_exam::Catalog<D> {
        self.entry.state.exams.active()
    }

    /// The effective RuleSet at this point, including an activated successor.
    pub fn contributor_rules(&self) -> Hash {
        self.entry
            .block
            .as_ref()
            .map_or(self.genesis.rules, |block| block.active_rules().rules)
    }

    /// Base loss edges from the authenticated catalog, including every loss
    /// kind regardless of sampling.
    pub fn contributor_base_documents(
        &self,
    ) -> impl Iterator<Item = (u8, nacre_exam::LossDocument)> + '_ {
        let catalog = self.contributor_catalog();
        (0..7).flat_map(move |kind| {
            catalog
                .bucket(kind)
                .into_iter()
                .flatten()
                .filter_map(move |entry| entry.loss.map(|loss| (kind, loss)))
        })
    }

    /// Agreed loss openings of all live starts. Once a start reaches its
    /// draw, its checked View supplies the entries instead of the ledger.
    pub fn contributor_opening_documents(
        &self,
    ) -> impl Iterator<Item = Result<(Hash, u8, nacre_exam::Document)>> + '_ {
        let state = &self.entry.state;
        let ledger = self.ledger().ledger();
        self.trial_starts().flat_map(move |start| {
            let frozen = state
                .windows
                .get(&start)
                .and_then(|window| state.trial_exams.get(&start)?.view(window.exam_trial()));
            let openings = frozen.map_or(&[][..], nacre_exam::TrialView::openings);
            let pending = if frozen.is_some() {
                &[][..]
            } else {
                ledger.exam_openings_at(start)
            };
            openings
                .iter()
                .map(|post| {
                    let id = nacre_codec::hash_object(HashContext::ExamDocument, &post.document);
                    Ok((id, post.problem.kind, post.document.clone()))
                })
                .chain(
                    pending
                        .iter()
                        .map(move |&id| self.agreed_opening_document(id)),
                )
        })
    }

    /// Decode an agreed opening not yet frozen into its trial's View under
    /// the Tx version of the rules that checked its posting block.
    fn agreed_opening_document(&self, id: Hash) -> Result<(Hash, u8, nacre_exam::Document)> {
        let state = &self.entry.state;
        let opening = super::replay::lookup(&state.openings, id).ok_or(Failure::MissingData)?;
        let version = self
            .entry_at(opening.height)?
            .state
            .rules
            .terms
            .authority_policy()
            .transaction_version();
        opening
            .contributor_loss_document(id, state.exams.active().pins().pool, version)
            .map_err(Failure::Exam)
    }

    pub fn edit_limits(&self) -> nacre_edit::Limits {
        let state = &self.entry.state;
        state.rules.scaled_limits(state.capacity.exponents())
    }

    /// The checked profile's edit limits after all delivery multipliers decay to one.
    /// The founding price flag and B at this block, for a local forward
    /// check priced as registration and landing price it.
    pub fn forward_terms(&self) -> nacre_rules::capacity::ForwardTerms {
        let state = &self.entry.state;
        let safety = state.rules.terms.safety().is_some();
        nacre_rules::capacity::ForwardTerms {
            safety,
            standalone: if safety { state.parent_delivery.job } else { 0 },
        }
    }

    pub fn unit_edit_limits(&self) -> nacre_edit::Limits {
        self.entry.state.rules.scaled_limits(Exponents::default())
    }

    pub fn mining_grant_parameters(&self) -> nacre_rules::grants::GrantParameters {
        self.entry.state.rules.terms.mining
    }

    /// Whether this author occupies a turn at the selected checked block.
    pub fn training_turn_occupied(&self, author: &Hash) -> bool {
        self.entry.state.live_registrations.occupies(author)
    }

    /// A deterministic keyless producer timestamp within the checked clock window.
    pub fn next_training_block_time(&self) -> Result<u64> {
        let median = self.order.median_at(self.at().height)?;
        let parameters = &self.entry.state.rules.order;
        let spacing = parameters.get("BlockMillis");
        let drift = parameters.get("BlockDrift");
        let parent = self
            .header()
            .map_or(self.genesis().time_ms, |header| header.time_ms);
        Ok(parent
            .saturating_add(spacing)
            .min(median.saturating_add(drift)))
    }

    /// Resolve a live signed registration from the same replay that accepted it.
    pub fn signed_training_registration(
        &self,
        start: u64,
        id: Hash,
    ) -> Result<(Arc<[u8]>, Arc<nacre_ledger::VerifiedCommitment>)> {
        self.entry
            .state
            .windows
            .get(&start)
            .ok_or(Failure::NotFound)?
            .signed_registration(id)
    }

    /// The checked exam view sealed by this trial's draw-input block.
    pub fn training_view(&self, trial: Trial) -> Result<&nacre_exam::TrialView<D>> {
        let exam = ExamTrial {
            anchor: trial.anchor,
            start: trial.heights.a,
            trial: trial.heights.j,
            draw_height: trial.heights.s,
        };
        self.entry
            .state
            .trial_exams
            .get(&exam.start)
            .and_then(|history| history.view(exam))
            .ok_or(Failure::Pending)
    }

    /// Include the prospective window when the selected parent opens it.
    pub fn training_trial(&self, start: u64) -> Result<Trial> {
        self.training_wire(start)?;
        Ok(self.order.start_trial_at(start, self.at().height)?.0)
    }

    /// Additional work for opening the next training window. The binary
    /// search uses at most floor(log2(n)) + 2 comparisons on a nonempty
    /// rejection list. The bounty count is available without visiting records.
    pub fn prospective_training_work(&self, start: u64) -> u64 {
        let choices = self.order.splits.len();
        let rejection_work = choices.checked_ilog2().map_or(0, |log| u64::from(log) + 2);
        rejection_work.saturating_add(self.ledger().ledger().promised_bounty_visits(start))
    }

    pub fn next_exam_transition(&self) -> bool {
        self.at().height.checked_add(1).is_none_or(|next| {
            self.entry.state.upgrades.due(next).is_some() || self.order.rejection_at(next).is_some()
        })
    }

    pub fn training_wire(&self, start: u64) -> Result<TrainingWire> {
        let parent = &self.entry.state;
        let height = parent.release.point.height;
        if height.checked_add(1) == Some(start) {
            if parent.upgrades.due(start).is_some() || self.order.rejection_at(start).is_some() {
                return Err(Failure::NotFound);
            }
            let (trial, terms) = self.order.start_trial_at(start, height)?;
            let (network, fork) = terms.context.net;
            let net = Net::new(network, fork).map_err(|_| Failure::Invalid("domain"))?;
            let edit = Window::opening_limits(&parent.rules, terms, parent)?;
            return Ok(TrainingWire::new(
                &parent.rules,
                attempt(net, trial),
                edit,
                terms.frozen,
            ));
        }
        let at = self.ancestor(start)?;
        let state = &self.nodes[&at.block_id].state;
        let window = state.windows.get(&start).ok_or(Failure::NotFound)?;
        Ok(window.training_wire(&state.rules))
    }

    /// What a commitment for the start at the next height must bind when
    /// the next block carries it (13 §2, work/commit-prepare): the start's
    /// terms, the anchor's registration parameters and the rules and pool of
    /// the carrying header. Only the published head has a next start.
    pub fn next_registration(&self) -> Result<NextRegistration> {
        let height = self.at().height;
        if height != self.order.height() {
            return Err(Failure::WrongBranch);
        }
        let start = height.checked_add(1).ok_or(Failure::Invalid("height"))?;
        // A scheduled transition or rejection at the start opens no trial.
        let wire = self.training_wire(start)?;
        let (trial, terms) = self.order.start_trial_at(start, height)?;
        let active = self.order.active();
        Ok(NextRegistration {
            start: terms,
            trial,
            parameters: self.entry.state.rules.registrations,
            rules: active.rules,
            pool: active.pool,
            wire,
        })
    }

    /// Price a proposed declaration using the trial's enrollment terms.
    pub fn proposed_training_fee(&self, start: u64, uses: u128, structural: bool) -> Result<u128> {
        let next = self
            .at()
            .height
            .checked_add(1)
            .ok_or(Failure::Invalid("height"))?;
        let (_, trial) = self.order.start_trial_at(start, self.at().height)?;
        if !trial.heights.registers(next) {
            return Err(Failure::NotFound);
        }
        let wire = self.training_wire(start)?;
        if uses > wire.edit.uses {
            return Err(Failure::Invalid("declaration uses"));
        }
        let anchor = self.entry_at(start - 1)?;
        Ok(anchor
            .state
            .rules
            .registrations
            .terms(trial.context, uses, structural)?
            .0)
    }

    /// Proposal bits that name the same started proposals at the anchor and
    /// in the next block's checked replay context.
    pub fn training_signal_mask(&self, start: u64) -> Result<u32> {
        let next = self
            .at()
            .height
            .checked_add(1)
            .ok_or(Failure::Invalid("height"))?;
        let parent = &self.entry.state;
        let window = parent.windows.get(&start).ok_or(Failure::NotFound)?;
        Ok(super::upgrade::signal_mask(
            &window.started,
            &parent.upgrades.started_at(next),
        ))
    }

    /// Live proposals at this point in increasing bit order, each with its
    /// stored space 15 terms and remaining principal.
    pub fn upgrade_proposals(&self) -> Result<Vec<LiveProposal>> {
        let state = &self.entry.state;
        state
            .upgrades
            .live
            .values()
            .map(|live| {
                let entry = state
                    .ledger
                    .ledger()
                    .proposal(live.row.id)?
                    .ok_or(Failure::Invalid("missing live proposal"))?;
                Ok(LiveProposal {
                    state: live.row.clone(),
                    entry,
                })
            })
            .collect()
    }

    /// The stored terms of one proposal still retained at this point,
    /// including a retiring leaf with a scheduled payment, and its live row.
    pub fn upgrade_proposal(
        &self,
        id: Hash,
    ) -> Result<
        Option<(
            nacre_ledger::ProposalEntry,
            Option<nacre_rules::ProposalState>,
        )>,
    > {
        let state = &self.entry.state;
        let Some(entry) = state.ledger.ledger().proposal(id)? else {
            return Ok(None);
        };
        let live = state
            .upgrades
            .live
            .values()
            .find(|live| live.row.id == id)
            .map(|live| live.row.clone());
        Ok(Some((entry, live)))
    }

    /// Whether a proposal ID was already posted on this branch, including
    /// terminal proposals whose leaves have been deleted.
    pub fn proposal_seen(&self, id: Hash) -> bool {
        self.entry.state.upgrades.seen(id)
    }

    /// Vote tallies and outcomes for an exact proposal ID on this branch,
    /// including after its ledger leaf and voting bit are released.
    pub fn upgrade_signal_window(&self, id: Hash) -> Option<SignalWindow> {
        self.entry.state.upgrades.signal_window(id)
    }

    /// Recheck a disclosed opening against the actual parent of its sole
    /// landing. The producer still applies the payload and full prefix checks.
    pub fn check_training_release(
        &self,
        start: u64,
        commit: Hash,
        position: usize,
        signals: u32,
    ) -> Result<()> {
        let parent = &self.entry.state;
        let window = parent.windows.get(&start).ok_or(Failure::NotFound)?;
        window.check_release(
            parent,
            self.training_signal_mask(start)?,
            commit,
            position,
            signals,
        )
    }

    /// Price a landing using the selected checked parent and the start's
    /// frozen exponents. Touches are borrowed from the retained window. A
    /// structural change or transition invalidates the interval before it.
    pub fn training_landing(&self, start: u64) -> Result<TrainingLanding<'_>> {
        let parent = &self.entry.state;
        let height = self.at().height;
        let next = height.checked_add(1).ok_or(Failure::Invalid("height"))?;
        if start == next {
            self.training_wire(start)?;
        } else if !self.trial_starts().contains(&start) || !parent.windows.contains_key(&start) {
            return Err(Failure::NotFound);
        }
        let (_, trial) = self.order.start_trial_at(start, height)?;
        let price = parent.parent_delivery;
        let auxiliary_work = parent
            .ledger
            .ledger()
            .promised_bounty_work(trial.heights.landing)?;
        let live = parent.capacity.exponents();
        let effective = live.landing(trial.frozen);
        let envelope = price.envelope(
            parent.rules.order.capacity().score_unit,
            live,
            effective,
            price.service,
            auxiliary_work,
        )?;
        // The node's own landing limits: the promise is a floor of the
        // budget and never reduces the landing ceiling.
        let limits =
            crate::node::regular::landing_limits(&parent.rules, price.service, effective, envelope);
        let writes = &parent.writes[parent.writes.partition_point(|(at, _)| *at < start)..];
        let reads = &parent.reads[parent.reads.partition_point(|(at, _)| *at < start)..];
        Ok(TrainingLanding {
            parent: parent.release,
            limits,
            auxiliary_work,
            forward: self.forward_terms(),
            last_structure_or_transition: parent
                .last_structure
                .max(self.order.last_transition_at(height)),
            writes,
            reads,
        })
    }

    pub fn ancestor_release(&self, height: u64) -> Result<Release> {
        let at = self.ancestor(height)?;
        Ok(self.nodes[&at.block_id].state.release)
    }

    /// Find where a previously checked release joins this selected ancestry.
    /// Detached checked blocks remain available after replacement.
    pub fn common_release(&self, release: Release) -> Result<Release> {
        let mut remaining = u64::MAX;
        self.common_release_bounded(release, &mut remaining)
    }

    pub(in crate::node) fn common_release_bounded(
        &self,
        mut release: Release,
        remaining: &mut u64,
    ) -> Result<Release> {
        loop {
            *remaining = remaining.checked_sub(1).ok_or(Failure::RateLimited)?;
            let height = release.point.height;
            if height <= self.at().height && self.ancestor_release(height)? == release {
                return Ok(release);
            }
            let entry = self
                .nodes
                .get(&release.block_id)
                .ok_or(Failure::WrongBranch)?;
            if entry.state.release != release || height == 0 {
                return Err(Failure::WrongBranch);
            }
            let parent = entry
                .block
                .as_ref()
                .ok_or(Failure::Unverified)?
                .header()
                .parent;
            release = self
                .nodes
                .get(&parent)
                .ok_or(Failure::MissingData)?
                .state
                .release;
        }
    }

    /// Sum checked accepted gain, in raw ticks, after the given ancestor.
    pub fn gain_since(&self, height: u64) -> Result<u128> {
        if height > self.at().height {
            return Err(Failure::WrongBranch);
        }
        let mut gain = 0;
        for height in height..self.at().height {
            let header = self
                .entry_at(height + 1)?
                .block
                .as_ref()
                .ok_or(Failure::Unverified)?
                .header();
            gain += u128::from(header.gain);
        }
        Ok(gain)
    }

    pub fn ledger(&self) -> &SettledLedger {
        &self.entry.state.ledger
    }

    /// Opening balances derived from the exact selected parent's proposal book.
    pub fn transaction_opening(&self) -> Result<(nacre_ledger::Ledger, u64)> {
        let height = self
            .at()
            .height
            .checked_add(1)
            .ok_or(nacre_codec::Error::LengthOverflow)?;
        let upgrades = &self.entry.state.upgrades;
        Ok(self.ledger().transaction_opening_with_upgrades(
            upgrades.due(height).map(|live| live.row.id),
            upgrades.retiring(),
        )?)
    }

    pub fn chainwork(&self) -> u128 {
        self.entry.state.chainwork
    }

    /// Claimed counters at the publication's head, even if a proved
    /// fault has moved the status read's verified boundary backward.
    pub fn head_counters(&self) -> Result<(u128, u64)> {
        let head = &self
            .nodes
            .get(&self.snapshot.head.block_id)
            .ok_or(Failure::MissingData)?
            .state;
        Ok((head.chainwork, head.ledger.improvements()))
    }

    /// The recorded local finality pin, including a pin in conflict.
    pub fn finalized(&self) -> Result<At> {
        let height = self.pinned_height.min(self.snapshot.head.height);
        let id = self.order.id_at(height).ok_or(Failure::MissingData)?;
        self.nodes
            .get(&id)
            .map(|entry| entry.state.release.into())
            .ok_or(Failure::MissingData)
    }

    pub fn next_work(&self) -> Result<u64> {
        Ok(self.order.next_work_after(self.at().height)?)
    }

    /// The header times a child of this published head may carry: after
    /// the median of recent times and at most BlockDrift beyond it, as the
    /// header check requires. A host clock is clamped into this window.
    pub fn child_times(&self) -> Result<std::ops::RangeInclusive<u64>> {
        let height = self.at().height;
        if height != self.order.height() {
            return Err(Failure::WrongBranch);
        }
        let median = self.order.median_at(height)?;
        let drift = self.order.active().parameters.get("BlockDrift");
        let first = median.checked_add(1).ok_or(crate::ARITHMETIC)?;
        let last = median.checked_add(drift).ok_or(crate::ARITHMETIC)?;
        Ok(first..=last)
    }

    pub fn receipts(&self) -> &[Receipt] {
        &self.entry.state.receipts
    }

    /// Matching locations in block order, bounded by the pinned endpoint.
    pub fn history_matches(&self, id: Hash) -> &[HistoryMatch] {
        self.history.matches(id, self.at().height)
    }

    /// Authority limits selected by checked replay for this block's transactions.
    pub fn transaction_parameters(&self) -> Result<&nacre_rules::ParameterTable> {
        self.transaction_parameters_at(self.at().height)
    }

    /// Successful activation settles under its successor. Other blocks use
    /// the rules that remain installed at the end of settlement.
    pub fn transaction_parameters_at(&self, height: u64) -> Result<&nacre_rules::ParameterTable> {
        let entry = self.entry_at(height)?;
        entry.block.as_ref().ok_or(Failure::NotFound)?;
        Ok(&entry.state.rules.table)
    }

    /// The indexed transaction and its receipt at the same execution position.
    pub fn history_transaction(&self, height: u64, index: usize) -> Result<HistoryTransaction<'_>> {
        let entry = self.entry_at(height)?;
        let at = At::from(entry.state.release);
        let tx = entry
            .state
            .history_transactions
            .get(index)
            .ok_or(Failure::NotFound)?;
        let receipt = entry.state.receipts.get(index).ok_or(Failure::Unverified)?;
        Ok(HistoryTransaction {
            at,
            sender: tx.sender,
            signed_id: tx.signed_id,
            receipt_id: tx.receipt_id,
            receipt,
            receipt_bytes: &tx.receipt,
            wire: tx.wire.clone(),
            inputs: self.inputs,
            capacity_source: self.capacity_source,
        })
    }

    /// Accounting effects of one executed block on the pinned ancestry.
    pub fn wallet_events(&self, height: u64) -> Result<(At, &[nacre_ledger::WalletEvent])> {
        let entry = self.entry_at(height)?;
        Ok((entry.state.release.into(), &entry.state.wallet_events))
    }

    /// Blocks up to this pin whose block pay went to `account`. The running
    /// count is for the published head, so only later blocks are read.
    pub fn paid_blocks(&self, account: Hash) -> Result<u64> {
        let mut blocks = self.history.paid(account);
        for height in self.at().height + 1..=self.publication.head.height {
            let id = self.order.id_at(height).ok_or(Failure::MissingData)?;
            let later = self.nodes.get(&id).ok_or(Failure::MissingData)?;
            if chain_history::paid(&later.state) == Some(account) {
                blocks = blocks.checked_sub(1).ok_or(Failure::Unverified)?;
            }
        }
        Ok(blocks)
    }

    pub fn genesis(&self) -> &Genesis {
        self.genesis
    }

    /// Genesis has its own object instead of a block header.
    pub fn header(&self) -> Option<&BlockHeader> {
        self.entry.block.as_ref().map(CheckedBlock::header)
    }

    pub fn header_envelope(&self) -> Option<&crate::HeaderEnvelope> {
        self.entry.block.as_ref().map(CheckedBlock::envelope)
    }

    pub fn score_check_coverage(&self) -> Result<ScoreCheckCoverage> {
        let rows = self.header().map_or(0, |header| header.item_count);
        Ok(if rows == 0 {
            ScoreCheckCoverage::NoRows
        } else {
            match self.recorded_check_plan()? {
                Some(items::CheckPlan::All) => ScoreCheckCoverage::Full { rows },
                Some(items::CheckPlan::Sample(checked)) => ScoreCheckCoverage::Sampled {
                    checked: checked.len() as u64,
                    rows,
                },
                None => ScoreCheckCoverage::Missing { rows },
            }
        })
    }

    pub(super) fn recorded_check_plan(&self) -> Result<Option<items::CheckPlan>> {
        self.admit_exam_read(self.check_plan_workspace())?;
        self.read_check_plan()
    }

    pub(super) fn check_plan_workspace(&self) -> u128 {
        if self.entry.panel.is_none() {
            return 0;
        }
        let Some(header) = self.header() else {
            return 0;
        };
        if self.archive.read_only() {
            return match self.inspected_plans.get(&self.at().block_id) {
                Some(items::CheckPlan::Sample(rows)) => {
                    rows.len() as u128 * size_of::<u64>() as u128
                }
                _ => 0,
            };
        }
        let plan_bytes = Archive::plan_bytes(header, self.mode);
        3 * plan_bytes + archive::RECORD_BUFFER_BYTES as u128
    }

    pub(super) fn read_check_plan(&self) -> Result<Option<items::CheckPlan>> {
        let Some(panel) = &self.entry.panel else {
            return Ok(None);
        };
        let header = self.entry.header()?;
        // A read-only archive keeps only the plans its inspection checked.
        if self.archive.read_only() {
            return Ok(self.inspected_plans.get(&self.at().block_id).cloned());
        }
        let state = &self.entry.state;
        Ok(
            match self.archive.checked_plan(
                header,
                panel,
                &state.rules.order,
                self.mode,
                state.budget.auxiliary_check_work,
            )? {
                SavedPlan::Valid(plan) => Some(plan),
                SavedPlan::Missing | SavedPlan::Unusable => None,
            },
        )
    }

    /// Retained inputs for this checked non-genesis block (12 §6). They are
    /// read from the journal, verified against their committed location and
    /// admitted against measured memory before loading.
    pub fn inputs(&self) -> Result<BlockInput> {
        let at = self.at();
        if at.height == 0 {
            return Err(Failure::NotFound);
        }
        if self.inputs.record(&at.block_id).is_none() {
            return Err(Failure::MissingData);
        }
        self.inputs.check_load(&at.block_id, self.capacity_source)?;
        self.inputs.load(&at.block_id)
    }

    /// Verify this block's retained parts without loading its payloads.
    pub fn verify_inputs(&self) -> Result<()> {
        self.admit_exam_read(self.input_verification_workspace()?)?;
        self.verify_retained_inputs()
    }

    pub(super) fn input_verification_workspace(&self) -> Result<u128> {
        let at = self.at();
        if at.height == 0 {
            return Err(Failure::NotFound);
        }
        if self.inputs.record(&at.block_id).is_none() {
            return Err(Failure::MissingData);
        }
        Ok(self
            .inputs
            .verification_growth(self.inputs.locations(&at.block_id)?)
            + (archive::RECORD_BUFFER_BYTES + size_of::<Hasher>()) as u128)
    }

    pub(super) fn verify_retained_inputs(&self) -> Result<()> {
        self.inputs.verify(&self.at().block_id)
    }

    /// Work heights of the live starts, oldest first. A trial enters this
    /// range when its opening block is checked and leaves after its landing.
    pub fn trial_starts(&self) -> std::ops::RangeInclusive<u64> {
        let height = self.at().height;
        let blocks = self.entry.state.rules.order.trials().blocks;
        let transition = self.order.last_transition_at(height);
        let first = height
            .saturating_sub(blocks - 2)
            .max(transition.saturating_add(1));
        first..=height
    }

    pub fn trial(&self, start: u64) -> Result<Trial> {
        if !self.trial_starts().contains(&start) {
            return Err(Failure::NotFound);
        }
        Ok(self.order.start_trial_at(start, self.at().height)?.0)
    }
}

#[cfg(test)]
#[path = "tests/suite/node_reads.rs"]
mod node_reads;

#[cfg(test)]
pub(super) mod test_counts {
    thread_local! {
        pub(in crate::node) static STATE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
}
