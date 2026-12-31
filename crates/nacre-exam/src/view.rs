//! Immutable trial panels built from checked branch history (05, 06, 08 §6.6).

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use nacre_codec::{Decode, Encode, Hash, HashContext, List, Reader, hash_object};

use crate::{
    Catalog, CatalogSource, DerivedEntry, Error, IndexedEntry, Member, Opening, Policy1, Problem,
    Public, Result,
    catalog::{BaseIndex, PostIndex},
    require, version,
};

const OPEN_BLOCKS: u64 = 2;
const PER_BLOCK: usize = 4;
const MAX_POSTS: usize = 8;

/// The complete wire commitment. Posts are opening Tx IDs in execution order.
/// Decoding this object alone does not establish membership in a trial.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct View {
    base: Hash,
    posts: List<Hash, MAX_POSTS>,
}

impl View {
    pub fn new(base: Hash, posts: &[Hash]) -> Result<Self> {
        require(posts.len() <= MAX_POSTS, "View post count")?;
        check_unique(posts)?;
        Ok(Self {
            base,
            posts: List::new(posts.to_vec())?,
        })
    }

    pub fn base(&self) -> Hash {
        self.base
    }

    pub fn posts(&self) -> &[Hash] {
        self.posts.as_slice()
    }

    pub fn hash(&self) -> Hash {
        hash_object(HashContext::ExamView, self)
    }
}

fn check_unique(posts: &[Hash]) -> std::result::Result<(), nacre_codec::Error> {
    for (i, id) in posts.iter().enumerate() {
        if posts[..i].contains(id) {
            return Err(nacre_codec::Error::InvalidValue("duplicate opening Tx ID"));
        }
    }
    Ok(())
}

impl Encode for View {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.base.encode(out);
        self.posts.encode(out);
    }
}

impl Decode for View {
    const MIN_ENCODED_LEN: usize = 35;
    const MAX_ENCODED_LEN: usize = 291;

    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, nacre_codec::Error> {
        version(reader, 1)?;
        let base = Hash::decode(reader)?;
        let posts = List::decode(reader)?;
        check_unique(posts.as_slice())?;
        Ok(Self { base, posts })
    }
}

/// A.id, a, j and s from the selected 06 trial. None enters the View bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExamTrial {
    pub anchor: Hash,
    pub start: u64,
    pub trial: u64,
    pub draw_height: u64,
}

/// Keep transaction order separate from the at-most-eight insertion points.
/// Each pair is (effective ordinal, index into posts).
#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct Overlay {
    posts: Vec<Arc<DerivedEntry>>,
    additions: [Vec<(u32, usize)>; 7],
}

pub(crate) enum Location<'a> {
    Base(u32),
    Post(&'a DerivedEntry),
}

impl Overlay {
    fn new<D>(base: &Catalog<D>, posts: Vec<Arc<DerivedEntry>>) -> Result<Self> {
        let mut overlay = Self {
            posts,
            ..Self::default()
        };
        for (i, post) in overlay.posts.iter().enumerate() {
            let kind = post.problem.kind;
            // Every agreed opening merges into its base loss bucket (05 One
            // View per trial). A quota-0 kind keeps the entry for this View
            // and the novelty history, but the draw never reads its bucket.
            let bucket = base.bucket(kind).ok_or(Error::Invalid("opening bucket"))?;
            let position = bucket.partition_point(|entry| entry.entry.family < post.problem.family);
            overlay.additions[usize::from(kind)].push((position as u32, i));
        }
        for additions in &mut overlay.additions {
            additions.sort_unstable_by_key(|&(_, i)| overlay.posts[i].problem.family);
            for (offset, (ordinal, _)) in additions.iter_mut().enumerate() {
                *ordinal = ordinal
                    .checked_add(offset as u32)
                    .ok_or(Error::Limit("effective ordinal"))?;
            }
        }
        Ok(overlay)
    }

    pub(crate) fn count<D>(&self, base: &Catalog<D>, kind: u8) -> Option<u32> {
        let count = base.bucket(kind)?.len();
        let added = self.additions.get(usize::from(kind)).map_or(0, Vec::len);
        u32::try_from(count.checked_add(added)?).ok()
    }

    pub(crate) fn locate(&self, kind: u8, ordinal: u32) -> Location<'_> {
        let Some(additions) = self.additions.get(usize::from(kind)) else {
            return Location::Base(ordinal);
        };
        let before = additions.partition_point(|&(position, _)| position < ordinal);
        if let Some(&(position, i)) = additions.get(before)
            && position == ordinal
        {
            return Location::Post(&self.posts[i]);
        }
        Location::Base(ordinal - before as u32)
    }

    pub(crate) fn entry<'a, D>(
        &'a self,
        base: &'a Catalog<D>,
        kind: u8,
        ordinal: u32,
    ) -> Option<&'a IndexedEntry> {
        match self.locate(kind, ordinal) {
            Location::Base(i) => base.entry(kind, i),
            Location::Post(post) => Some(&post.indexed),
        }
    }
}

/// One resolved draw input. The original verified base stays pinned even
/// after a switch. Every ordinal in this API is in the merged bucket.
#[derive(Clone, Debug)]
pub struct TrialView<D = Public> {
    trial: ExamTrial,
    view: View,
    pub(crate) base: Arc<Catalog<D>>,
    pub(crate) overlay: Arc<Overlay>,
}

impl<D> TrialView<D> {
    pub fn trial(&self) -> ExamTrial {
        self.trial
    }

    pub fn view(&self) -> &View {
        &self.view
    }

    pub fn policy1(&self) -> Option<&Policy1> {
        self.base.policy1()
    }

    pub fn openings(&self) -> &[Arc<DerivedEntry>] {
        &self.overlay.posts
    }

    pub fn count(&self, kind: u8) -> Option<u32> {
        self.overlay.count(&self.base, kind)
    }

    pub fn entry(&self, kind: u8, ordinal: u32) -> Option<&IndexedEntry> {
        self.overlay.entry(&self.base, kind, ordinal)
    }

    pub fn load_problem(
        &self,
        kind: u8,
        ordinal: u32,
        source: &mut impl CatalogSource,
    ) -> Result<Problem> {
        match self.overlay.locate(kind, ordinal) {
            Location::Base(i) => self.base.load_problem(kind, i, source),
            Location::Post(post) => Ok(post.problem.clone()),
        }
    }
}

/// Components are joined by original IDs committed together in a Problem.
#[derive(Clone, Debug, Default)]
struct FamilyHistory {
    parents: BTreeMap<Hash, Hash>,
    labels: BTreeMap<Hash, Hash>,
}

impl FamilyHistory {
    fn initial(base: &BaseIndex) -> Self {
        Self::default().extended(base).expect("initial catalog")
    }

    fn root(&self, mut original: Hash) -> Option<Hash> {
        loop {
            let parent = *self.parents.get(&original)?;
            if parent == original {
                return Some(original);
            }
            original = parent;
        }
    }

    fn visit(&self, base: &BaseIndex, mut apply: impl FnMut(Hash, BTreeSet<Hash>)) -> Result<()> {
        let mut families = BTreeMap::<Hash, Vec<Hash>>::new();
        for (&original, &family) in &base.originals {
            families.entry(family).or_default().push(original);
        }
        let mut seen = BTreeSet::new();
        for (family, originals) in families {
            let mut minimum = originals[0];
            let mut joined = BTreeSet::new();
            let mut known = BTreeSet::new();
            for original in originals {
                if let Some(root) = self.root(original) {
                    known.insert(root);
                    minimum = minimum.min(self.labels[&root]);
                    joined.insert(root);
                } else {
                    joined.insert(original);
                }
            }
            require(known.is_disjoint(&seen), "historical family split")?;
            require(
                known.is_empty() || family == minimum,
                "historical family label",
            )?;
            seen.extend(known);
            apply(family, joined);
        }
        Ok(())
    }

    fn extended(&self, base: &BaseIndex) -> Result<Self> {
        let mut updated = self.clone();
        self.visit(base, |family, joined| {
            let root = *joined.first().expect("nonempty catalog family");
            updated
                .parents
                .extend(joined.into_iter().map(|member| (member, root)));
            updated.labels.insert(root, family);
        })?;
        Ok(updated)
    }
}

/// Branch-local index. Clone at a common checked prefix and switch the
/// resulting history together with the ledger. Catalogs and panels are shared.
#[derive(Clone, Debug)]
pub struct ExamHistory<D = Public> {
    catalogs: BTreeMap<u64, Arc<Catalog<D>>>,
    novelty: Arc<BaseIndex>,
    families: Arc<FamilyHistory>,
    through: u64,
    last_start: u64,
    views: BTreeMap<u64, Arc<TrialView<D>>>,
    posted: Arc<PostIndex>,
}

impl<D> ExamHistory<D> {
    pub fn new(base: Catalog<D>) -> Self {
        Self {
            novelty: Arc::clone(&base.novelty),
            families: Arc::new(FamilyHistory::initial(&base.novelty)),
            catalogs: BTreeMap::from([(0, Arc::new(base))]),
            through: 0,
            last_start: 0,
            views: BTreeMap::new(),
            posted: Arc::default(),
        }
    }

    /// The history clone copies these indexes and shares their values.
    pub fn clone_index_bytes(&self) -> u128 {
        (self.views.len() + self.catalogs.len()) as u128 * 64
    }

    /// Catalog indexes, novelty, and historical views reachable from this branch.
    pub fn capacity_bytes(&self, seen: &mut impl nacre_codec::SeenAddresses) -> [u128; 3] {
        let catalogs = self
            .catalogs
            .values()
            .map(|catalog| catalog.capacity_bytes(seen))
            .sum();
        let mut novelty = 0;
        if seen.insert(Arc::as_ptr(&self.novelty) as usize) {
            novelty += self.novelty.capacity_bytes();
        }
        if seen.insert(Arc::as_ptr(&self.families) as usize) {
            novelty += (88 * (self.families.parents.len() + self.families.labels.len())) as u128;
        }
        let mut views = ((self.views.len() + self.catalogs.len()) * 40) as u128;
        let mut post_bytes = |post: &Arc<DerivedEntry>| {
            if seen.insert(Arc::as_ptr(post) as usize) {
                // The opening caps the wire and owns the parsed source, problem and document.
                2 * crate::opening::MAX_OPEN_BYTES as u128
            } else {
                0
            }
        };
        for view in self.views.values() {
            views += view.overlay.posts.iter().map(&mut post_bytes).sum::<u128>();
            views += size_of::<TrialView<D>>() as u128
                + (view.overlay.posts.capacity() * size_of::<Arc<DerivedEntry>>()) as u128
                + view
                    .overlay
                    .additions
                    .iter()
                    .map(|bucket| (bucket.capacity() * size_of::<(u32, usize)>()) as u128)
                    .sum::<u128>();
        }
        // Retired openings can outlive a view. Count the remaining allocation
        // through its posting index when neither catalog nor view owns it here.
        novelty += self.posted.capacity_bytes(seen);
        [catalogs, novelty, views]
    }

    fn pinned_at(&self, height: u64) -> &Arc<Catalog<D>> {
        self.catalogs
            .range(..=height)
            .next_back()
            .expect("genesis catalog")
            .1
    }

    /// Base at a checked historical height. For migration on a transition
    /// block h, draw on the predecessor returned for h−1.
    pub fn catalog_at(&self, height: u64) -> &Catalog<D> {
        self.pinned_at(height)
    }

    pub fn active(&self) -> &Catalog<D> {
        self.catalog_at(self.through)
    }

    pub fn catalog_difference(
        &self,
        height: u64,
    ) -> Option<impl Iterator<Item = (Hash, Option<Member>, Option<Member>)> + '_> {
        let previous = self.catalog_at(height.checked_sub(1)?);
        Some(previous.difference(self.catalogs.get(&height)?))
    }

    /// Check a staged successor at proposal time. Activation repeats this
    /// check against the actual parent, including interrupted agreements.
    pub fn check_base(&self, base: &Catalog<D>, source: &mut impl CatalogSource) -> Result<()> {
        self.posted.check_base(&base.novelty, source)?;
        self.families.visit(&base.novelty, |_, _| {})
    }

    /// Install an already staged successor on its transition block. Never
    /// carry its predecessor's additions forward, even if a Pool ID recurs.
    pub fn activate(
        &mut self,
        height: u64,
        base: Catalog<D>,
        source: &mut impl CatalogSource,
    ) -> Result<()> {
        require(height > self.through, "activation order")?;
        if base.pins() != self.active().pins() {
            self.check_base(&base, source)?;
            self.families = Arc::new(self.families.extended(&base.novelty)?);
            Arc::make_mut(&mut self.novelty).include(&base.novelty);
            self.catalogs.insert(height, Arc::new(base));
        }
        self.through = height;
        self.last_start = height;
        Ok(())
    }

    /// Historical lookup for the ledger's ExamChecks::duplicate. The ledger
    /// also covers current agreements, including earlier executions in the
    /// same block. Propagate missing data to it.
    pub fn duplicate(
        &self,
        original: Hash,
        normalized: Hash,
        tokens: &[u32],
        source: &mut impl CatalogSource,
    ) -> Result<bool> {
        if self
            .active()
            .policy1()
            .is_some_and(|policy| policy.excludes(original) || policy.excludes(normalized))
        {
            return Ok(true);
        }
        self.novelty
            .duplicate(&self.posted, original, normalized, tokens, source)
    }

    /// Historical snapshots held by the order node own their Views.
    /// Drop references in a new branch head after leaving the trial.
    /// The novelty and catalog history remains available for later trials.
    pub fn archive_views(&mut self) {
        self.views.clear();
    }

    pub fn view(&self, trial: ExamTrial) -> Option<&TrialView<D>> {
        self.views
            .get(&trial.start)
            .map(Arc::as_ref)
            .filter(|v| v.trial == trial)
    }

    /// At s, pass Ledger::exam_openings() from this branch and look up each
    /// authenticated Tx in its archive. Record even an empty or unused draw.
    /// No state is installed if any input is missing or inconsistent.
    pub fn record_view<'a>(
        &mut self,
        trial: ExamTrial,
        agreed: &[Hash],
        lookup: impl FnMut(Hash) -> Result<Option<Opening<'a>>>,
    ) -> Result<&TrialView<D>> {
        let (view, posts) = self.resolve(trial, trial.draw_height, agreed, lookup)?;
        let base = Arc::clone(self.pinned_at(trial.start - 1));
        let overlay = Arc::new(Overlay::new(&base, posts)?);
        self.remember(&overlay.posts);
        self.through = self.through.max(trial.draw_height);
        self.last_start = trial.start;
        let resolved = TrialView {
            trial,
            view,
            base,
            overlay,
        };
        Ok(self
            .views
            .entry(trial.start)
            .or_insert_with(|| Arc::new(resolved)))
    }

    /// A transition at or before s can follow successful openings. Archive
    /// their entries without making a panel. Use the ledger through h−1,
    /// before the transition clears the opening list, then activate at h.
    pub fn retire_interrupted<'a>(
        &mut self,
        trial: ExamTrial,
        height: u64,
        agreed: &[Hash],
        lookup: impl FnMut(Hash) -> Result<Option<Opening<'a>>>,
    ) -> Result<()> {
        require(
            trial.start < height && height <= trial.draw_height,
            "interruption height",
        )?;
        let (_, posts) = self.resolve(trial, height, agreed, lookup)?;
        self.remember(&posts);
        self.through = self.through.max(height - 1);
        self.last_start = trial.start;
        Ok(())
    }

    fn remember(&mut self, posts: &[Arc<DerivedEntry>]) {
        if !posts.is_empty() {
            let index = Arc::make_mut(&mut self.posted);
            for post in posts {
                index.insert(post);
            }
        }
    }

    fn resolve<'a>(
        &self,
        trial: ExamTrial,
        cutoff: u64,
        agreed: &[Hash],
        mut lookup: impl FnMut(Hash) -> Result<Option<Opening<'a>>>,
    ) -> Result<(View, Vec<Arc<DerivedEntry>>)> {
        let first = trial
            .draw_height
            .checked_sub(OPEN_BLOCKS)
            .ok_or(Error::Invalid("draw height"))?;
        require(
            trial.start > self.last_start && matches!(first.checked_sub(trial.start), Some(1..=32)),
            "trial order",
        )?;
        let base = self.pinned_at(trial.start - 1);
        let outcome_enabled = base.policy1().is_some();
        if outcome_enabled {
            require(agreed.len() <= PER_BLOCK, "trial opening count")?;
        }
        let view = View::new(base.pins().pool, agreed)?;
        let mut posts = Vec::with_capacity(agreed.len());
        let mut previous = None;
        let mut per_block = [0; OPEN_BLOCKS as usize];
        let mut earlier = PostIndex::default();
        for &id in agreed {
            let open = lookup(id)?.ok_or(Error::MissingOpening(id))?;
            require((first..cutoff).contains(&open.height), "opening height")?;
            let position = (open.height, open.index);
            require(previous.is_none_or(|last| last < position), "opening order")?;
            previous = Some(position);
            let count = &mut per_block[(open.height - first) as usize];
            *count += 1;
            require(*count <= PER_BLOCK, "openings per block")?;
            // The core decodes under the authenticated rules of its inclusion
            // block (08 §5), with the strict version and Tx ID checks.
            let post = Arc::new(open.derive_for_version(id, view.base, open.tx_version)?);
            let family = post.problem.family;
            require(
                base.policy1().is_none_or(|policy| {
                    !policy.excludes(family) && !policy.excludes(post.normalized)
                }),
                "stored outcome counterpart in opening",
            )?;
            require(
                !self.novelty.ids.contains(&family)
                    && !self.posted.contains(&post)
                    && !earlier.contains(&post),
                "duplicate opening",
            )?;
            earlier.insert(&post);
            posts.push(post);
        }
        Ok((view, posts))
    }
}
