use std::{collections::HashMap, fs::File, io};

use nacre_codec::{Encode, Hash, HashContext, Hasher, VarU64};

use super::{
    InventoryEntry, InventoryRole, SpillFile, Workspace, exact_copies_clear,
    find_shingle_pairs::{ShingleBudget, ShingleReason, visit_with_spill},
    workspace_allocation,
};
use crate::records::{BLOB_DATA_BYTES, BLOB_VERSION};

/// The custodian's finding for a source or derived record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FamilyProvenance {
    Cleared,
    Unresolved,
    ExcludedFixture,
}

/// An otherwise eligible catalog record. A behavior candidate is one variant
/// of the problem to assemble from the family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FamilyCandidate {
    Loss { kind: u8, document: Hash },
    Behavior { kind: u8 },
}

impl FamilyCandidate {
    fn kind(self) -> u8 {
        match self {
            Self::Loss { kind, .. } | Self::Behavior { kind } => kind,
        }
    }

    fn valid(self) -> bool {
        match self {
            Self::Loss { kind, .. } => kind < 7,
            Self::Behavior { kind } => (7..25).contains(&kind),
        }
    }
}

pub struct FamilyRecord<'a, Id> {
    pub entry: InventoryEntry<'a, Id>,
    /// The remaining original byte streams for a multi-source record.
    pub additional_originals: &'a [&'a [u8]],
    /// Complete original source token streams, before any prompt wrapping.
    /// Exact checks use these streams and `entry.tokens`. Family review uses
    /// the same streams by default and can supply a reviewed shingle selection.
    pub source_tokens: &'a [&'a [u32]],
    pub provenance: FamilyProvenance,
    /// Custodian-checked identity of the source project, or `None` for a
    /// cleared standalone work. Use the project identity across splits and
    /// revisions. The hosting dataset has no bearing on this identity.
    pub project: Option<Hash>,
    /// Supplied only for eligible proposed or retained catalog records.
    pub candidate: Option<FamilyCandidate>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Relationship {
    SameWork,
    Revision,
    Translation,
    RelatedTemplate,
    AlternativeBranch,
    ConversationTree,
    RepositoryTask,
}

pub struct FamilyLink<Id> {
    pub first: Id,
    pub second: Id,
    pub relationship: Relationship,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JoinReason {
    Custodian(Relationship),
    Shingles(ShingleReason),
    ContainedCall,
}

#[derive(Clone, Copy)]
pub struct FamilyBudget {
    pub index_bytes: usize,
    pub pair_bytes: usize,
    /// Family and shingle working storage in bytes, excluding input
    /// records, comparison keys, pair output and allocator overhead.
    pub workspace_bytes: usize,
    /// Shingle enumeration work units, as in [ShingleBudget::work].
    pub work: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum FamilyRepresentative<Id> {
    Loss {
        kind: u8,
        member: Id,
        document: Hash,
    },
    Behavior {
        kind: u8,
        variants: Vec<Id>,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub struct Family<Id> {
    pub label: Hash,
    pub members: Vec<Id>,
    pub representative: Option<FamilyRepresentative<Id>>,
    /// A proposed catalog family with no retained or retired member.
    pub fresh: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub enum FamilyBlock {
    ExactCopyCheck,
    UnknownLink,
    ExcludedFixture,
    UnresolvedProvenance,
    InvalidOriginal,
    InvalidCandidate,
    InconsistentHistory,
    FamilyOverlap,
    ProjectOverlap(Hash),
    CrossKind(Hash),
}

/// Private operator result. Share only [Self::passed] with contributors.
#[derive(Debug, Eq, PartialEq)]
pub enum FamilyReview<Id> {
    /// Families sorted by label, with members and variants sorted by entry ID.
    Passed(Vec<Family<Id>>),
    Blocked(FamilyBlock),
}

impl<Id> FamilyReview<Id> {
    pub fn passed(&self) -> bool {
        matches!(self, Self::Passed(_))
    }
}

/// Review a complete offline inventory, including exclusions and all history.
/// Proposed, retained and retired material belong to the catalog evaluation
/// split. Audit records are blind material. Project identity is checked for
/// overlap independently of family membership.
///
/// Supply a private, disposable random-access read/write scratch file with
/// append mode disabled when either index may spill. Its contents can be
/// overwritten. Keep its file cursor exclusive to the review. Exhausting a
/// budget returns an error for an incomplete review.
///
/// The private evidence sink receives every distinct join reason, including
/// edges whose endpoints are already connected. It receives canonical
/// custodian edges followed by ascending shingle pairs. Keep the evidence
/// private and treat it as incomplete on I/O error or early rejection.
pub fn review_families<Id: Ord + Clone>(
    records: Vec<FamilyRecord<'_, Id>>,
    links: &[FamilyLink<Id>],
    budget: FamilyBudget,
    scratch: Option<&mut File>,
    record_join: impl FnMut(&Id, &Id, JoinReason) -> io::Result<()>,
) -> io::Result<FamilyReview<Id>> {
    review_families_inner(
        records,
        |_| ShingleStreams::WithOriginals(std::iter::empty()),
        links,
        &[],
        budget,
        scratch.map(SpillFile::Borrowed).as_mut(),
        record_join,
    )
}

/// Review families using one delete-on-close file in an owner-private scratch
/// directory. The file is released even when the evidence sink cancels.
#[cfg(windows)]
pub fn review_families_with_private_scratch<Id: Ord + Clone>(
    records: Vec<FamilyRecord<'_, Id>>,
    links: &[FamilyLink<Id>],
    budget: FamilyBudget,
    directory: &std::path::Path,
    record_join: impl FnMut(&Id, &Id, JoinReason) -> io::Result<()>,
) -> io::Result<FamilyReview<Id>> {
    let mut scratch = SpillFile::create(directory)?;
    review_families_inner(
        records,
        |_| ShingleStreams::WithOriginals(std::iter::empty()),
        links,
        &[],
        budget,
        Some(&mut scratch),
        record_join,
    )
}

pub(super) enum ShingleStreams<I> {
    WithOriginals(I),
    Complete(I),
}

pub(super) fn review_families_inner<'a, Id: Ord + Clone, I: IntoIterator<Item = &'a [u32]>>(
    mut records: Vec<FamilyRecord<'a, Id>>,
    shingle_streams: impl Fn(&Id) -> ShingleStreams<I>,
    links: &[FamilyLink<Id>],
    contained_calls: &[(Id, Id)],
    budget: FamilyBudget,
    mut scratch: Option<&mut SpillFile<'_>>,
    mut record_join: impl FnMut(&Id, &Id, JoinReason) -> io::Result<()>,
) -> io::Result<FamilyReview<Id>> {
    records.sort_unstable_by(|a, b| a.entry.id.cmp(&b.entry.id));
    if !exact_copies_clear(
        &records,
        |record| &record.entry,
        |record| record.additional_originals,
        |record| record.source_tokens,
        budget.index_bytes,
        scratch.as_deref_mut(),
    )? {
        return Ok(FamilyReview::Blocked(FamilyBlock::ExactCopyCheck));
    }

    let mut workspace = Workspace::new(budget.workspace_bytes);
    let groups = records.chunk_by(|a, b| a.entry.id == b.entry.id);
    let count = groups.clone().count();
    let mut nodes = workspace.vec(count)?;
    let mut components = Components::new(count, &mut workspace)?;
    let mut search_workspace = workspace;
    let mut streams = Vec::new();
    for group in groups {
        let node = match Node::from_group(group) {
            Ok(node) => node,
            Err(block) => return Ok(FamilyReview::Blocked(block)),
        };
        let row = nodes.len();
        let selection = shingle_streams(node.id);
        let originals = matches!(&selection, ShingleStreams::WithOriginals(_))
            .then_some(group)
            .into_iter()
            .flatten()
            .flat_map(|record| record.source_tokens.iter().copied());
        let (rendering, selected) = match selection {
            ShingleStreams::WithOriginals(selected) => (group[0].entry.tokens, selected),
            ShingleStreams::Complete(selected) => (None, selected),
        };
        for tokens in originals.chain(rendering).chain(selected) {
            search_workspace.reserve_one(&mut streams)?;
            streams.push((row, tokens));
        }
        nodes.push(node);
    }

    let mut edge_workspace = search_workspace;
    let edge_count = links
        .len()
        .checked_add(contained_calls.len())
        .ok_or_else(|| io::Error::other("family edge count overflow"))?;
    let mut edges = edge_workspace.vec(edge_count)?;
    let relationships = links
        .iter()
        .map(|link| (&link.first, &link.second, Some(link.relationship)));
    let contained = contained_calls
        .iter()
        .map(|(first, second)| (first, second, None));
    for (first, second, relationship) in relationships.chain(contained) {
        let row = |id| nodes.binary_search_by(|node| node.id.cmp(id));
        let (Ok(first), Ok(second)) = (row(first), row(second)) else {
            return Ok(FamilyReview::Blocked(FamilyBlock::UnknownLink));
        };
        edges.push((first.min(second), first.max(second), relationship));
    }
    edges.sort_unstable();
    edges.dedup();

    for (first, second, relationship) in edges {
        record_join(
            nodes[first].id,
            nodes[second].id,
            relationship.map_or(JoinReason::ContainedCall, JoinReason::Custodian),
        )?;
        components.join(first, second);
    }
    visit_with_spill(
        streams,
        ShingleBudget {
            work: budget.work,
            workspace_bytes: search_workspace.remaining,
            pair_bytes: budget.pair_bytes,
        },
        scratch,
        |&first, &second, reason| {
            record_join(
                nodes[first].id,
                nodes[second].id,
                JoinReason::Shingles(reason),
            )?;
            components.join(first, second);
            Ok(())
        },
    )
    .map_err(io::Error::other)?;

    for (row, node) in nodes.iter_mut().enumerate() {
        node.component = components.root(row);
    }
    summarize(nodes, workspace)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Split {
    Catalog,
    Training,
    Control,
    Blind,
    Excluded,
}

impl From<InventoryRole> for Split {
    fn from(role: InventoryRole) -> Self {
        match role {
            InventoryRole::Proposed | InventoryRole::Retained | InventoryRole::Retired => {
                Self::Catalog
            }
            InventoryRole::Training => Self::Training,
            InventoryRole::Control => Self::Control,
            InventoryRole::Audit => Self::Blind,
            InventoryRole::Excluded => Self::Excluded,
        }
    }
}

struct Node<'a, Id> {
    component: usize,
    id: &'a Id,
    original: Option<Hash>,
    split: Split,
    project: Option<Hash>,
    historical: bool,
    candidate: Option<FamilyCandidate>,
}

impl<'a, Id> Node<'a, Id> {
    // Spec 05 permits repeated IDs only for identical retained/retired content.
    fn from_group(group: &'a [FamilyRecord<'_, Id>]) -> Result<Self, FamilyBlock> {
        let first = &group[0];
        let split = Split::from(first.entry.role);
        if split != Split::Excluded
            && group
                .iter()
                .any(|record| record.provenance == FamilyProvenance::ExcludedFixture)
        {
            return Err(FamilyBlock::ExcludedFixture);
        }
        if group
            .iter()
            .any(|record| record.provenance == FamilyProvenance::Unresolved)
        {
            return Err(FamilyBlock::UnresolvedProvenance);
        }
        let mut original = None;
        for data in group.iter().flat_map(|record| {
            record
                .entry
                .original
                .into_iter()
                .chain(record.additional_originals.iter().copied())
        }) {
            if data.len() > BLOB_DATA_BYTES {
                return Err(FamilyBlock::InvalidOriginal);
            }
            let id = original_blob_id(data);
            original = Some(original.map_or(id, |previous: Hash| previous.min(id)));
        }
        if original.is_none() && split != Split::Excluded {
            return Err(FamilyBlock::InvalidOriginal);
        }
        if group.iter().any(|record| {
            record.candidate.is_some_and(|candidate| {
                !candidate.valid()
                    || !matches!(
                        record.entry.role,
                        InventoryRole::Proposed | InventoryRole::Retained
                    )
            })
        }) {
            return Err(FamilyBlock::InvalidCandidate);
        }

        let mut current = group
            .iter()
            .filter(|record| record.entry.role != InventoryRole::Retired);
        let candidate = current.next().and_then(|record| record.candidate);
        if current.any(|record| record.candidate != candidate)
            || group.iter().any(|record| {
                record.project != first.project
                    || record.additional_originals != first.additional_originals
            })
        {
            return Err(FamilyBlock::InconsistentHistory);
        }
        Ok(Self {
            component: 0,
            id: &first.entry.id,
            original,
            split,
            project: first.project,
            historical: first.entry.role.historical(),
            candidate,
        })
    }
}

/// Compute the raw original's canonical Blob ID without encoding a copy.
pub fn original_blob_id(data: &[u8]) -> Hash {
    let mut prefix = Vec::with_capacity(6);
    BLOB_VERSION.encode(&mut prefix);
    VarU64(data.len() as u64).encode(&mut prefix);
    let mut hasher = Hasher::new(HashContext::ExamBlob);
    hasher.update(&prefix);
    hasher.update(data);
    hasher.finalize()
}

struct Components {
    parents: Vec<usize>,
    sizes: Vec<usize>,
}

impl Components {
    fn new(count: usize, workspace: &mut Workspace) -> io::Result<Self> {
        let mut parents = workspace.vec(count)?;
        parents.extend(0..count);
        let mut sizes = workspace.vec(count)?;
        sizes.resize(count, 1);
        Ok(Self { parents, sizes })
    }

    fn root(&mut self, mut row: usize) -> usize {
        while self.parents[row] != row {
            self.parents[row] = self.parents[self.parents[row]];
            row = self.parents[row];
        }
        row
    }

    fn join(&mut self, first: usize, second: usize) {
        let (mut first, mut second) = (self.root(first), self.root(second));
        if first == second {
            return;
        }
        if self.sizes[first] < self.sizes[second] {
            std::mem::swap(&mut first, &mut second);
        }
        self.parents[second] = first;
        self.sizes[first] += self.sizes[second];
    }
}

fn summarize<Id: Ord + Clone>(
    mut nodes: Vec<Node<'_, Id>>,
    mut workspace: Workspace,
) -> io::Result<FamilyReview<Id>> {
    let mut project_workspace = workspace;
    let mut projects = HashMap::new();
    for node in &nodes {
        if let Some(project) = node.project {
            match projects.get(&project) {
                Some(split) if *split != node.split => {
                    return Ok(FamilyReview::Blocked(FamilyBlock::ProjectOverlap(project)));
                }
                Some(_) => {}
                None => {
                    project_workspace.charge::<(Hash, Split)>(1)?;
                    projects.try_reserve(1).map_err(workspace_allocation)?;
                    projects.insert(project, node.split);
                }
            }
        }
    }
    drop(projects);

    nodes.sort_unstable_by(|a, b| a.component.cmp(&b.component).then_with(|| a.id.cmp(b.id)));
    let mut groups = Vec::new();
    for members in nodes.chunk_by(|a, b| a.component == b.component) {
        let split = members[0].split;
        if members.iter().any(|node| node.split != split) {
            let block = if members.iter().any(|node| node.split == Split::Excluded) {
                FamilyBlock::ExcludedFixture
            } else {
                FamilyBlock::FamilyOverlap
            };
            return Ok(FamilyReview::Blocked(block));
        }
        if split == Split::Excluded {
            continue;
        }
        let label = members
            .iter()
            .filter_map(|node| node.original)
            .min()
            .unwrap();
        workspace.reserve_one(&mut groups)?;
        groups.push((label, members));
    }
    groups.sort_unstable_by_key(|(label, _)| *label);
    let mut families = workspace.vec(groups.len())?;
    for (label, members) in groups {
        let candidates = || {
            members
                .iter()
                .filter_map(|node| node.candidate.map(|candidate| (node.id, candidate)))
        };
        let first = candidates().next().map(|(_, candidate)| candidate);
        let representative = match first {
            None => None,
            Some(first) => {
                if candidates().any(|(_, candidate)| candidate.kind() != first.kind()) {
                    return Ok(FamilyReview::Blocked(FamilyBlock::CrossKind(label)));
                }
                Some(match first {
                    FamilyCandidate::Loss { kind, .. } => {
                        let (document, member) = candidates()
                            .filter_map(|(id, candidate)| match candidate {
                                FamilyCandidate::Loss { document, .. } => Some((document, id)),
                                FamilyCandidate::Behavior { .. } => None,
                            })
                            .min()
                            .unwrap();
                        FamilyRepresentative::Loss {
                            kind,
                            member: member.clone(),
                            document,
                        }
                    }
                    FamilyCandidate::Behavior { kind } => {
                        let mut variants = workspace.vec(candidates().count())?;
                        variants.extend(candidates().map(|(id, _)| id.clone()));
                        FamilyRepresentative::Behavior { kind, variants }
                    }
                })
            }
        };

        let fresh =
            members[0].split == Split::Catalog && !members.iter().any(|node| node.historical);
        let mut ids = workspace.vec(members.len())?;
        ids.extend(members.iter().map(|node| node.id.clone()));
        families.push(Family {
            label,
            members: ids,
            representative,
            fresh,
        });
    }
    Ok(FamilyReview::Passed(families))
}

#[cfg(test)]
mod tests {
    use nacre_codec::{BoundedBytes, hash_object};

    use super::*;
    use crate::{
        Blob,
        catalog::comparison_id,
        offline::{check_exact_copies_with_budget, find_shingle_pairs},
    };

    const MEMORY: FamilyBudget = FamilyBudget {
        index_bytes: usize::MAX,
        pair_bytes: usize::MAX,
        workspace_bytes: usize::MAX,
        work: u64::MAX,
    };
    const SPILL: FamilyBudget = FamilyBudget {
        index_bytes: 0,
        pair_bytes: 0,
        ..MEMORY
    };

    fn row(id: u8, role: InventoryRole, original: &[u8]) -> FamilyRecord<'_, u8> {
        FamilyRecord {
            entry: InventoryEntry {
                id,
                role,
                original: Some(original),
                rendering: None,
                tokens: None,
            },
            additional_originals: &[],
            source_tokens: &[],
            provenance: FamilyProvenance::Cleared,
            project: None,
            candidate: None,
        }
    }

    fn link(first: u8, second: u8, relationship: Relationship) -> FamilyLink<u8> {
        FamilyLink {
            first,
            second,
            relationship,
        }
    }

    fn loss(kind: u8, digest: u8) -> Option<FamilyCandidate> {
        Some(FamilyCandidate::Loss {
            kind,
            document: [digest; 32],
        })
    }

    fn scratch(append: bool) -> io::Result<File> {
        Ok(crate::offline::test_scratch(append)?.0)
    }

    fn blob(data: &[u8]) -> Hash {
        hash_object(
            HashContext::ExamBlob,
            &Blob {
                data: BoundedBytes::new(data.to_vec()).unwrap(),
            },
        )
    }

    fn passed(review: FamilyReview<u8>) -> Vec<Family<u8>> {
        match review {
            FamilyReview::Passed(families) => families,
            FamilyReview::Blocked(reason) => panic!("unexpected block: {reason:?}"),
        }
    }

    #[test]
    #[cfg(windows)]
    fn win_private_family_scratch_cleans_up_after_cancellation() -> io::Result<()> {
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };

        use nacre_host::windows::files::{Directory, Name};

        use find_shingle_pairs::ShinglePairError;

        let root = std::env::temp_dir();
        let parent = Directory::open(&root)?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;
        let name = Name::text(&format!(
            "exam-test-{}-{}",
            std::process::id(),
            nonce.as_nanos()
        ))?;
        let directory = parent.create_private_child(&name)?;
        let path = root.join(name.to_os_string());
        let ordinary = path.join("inherited");
        fs::create_dir(&ordinary)?;

        let left: Vec<_> = (0..21).chain([21]).collect();
        let right: Vec<_> = (0..21).chain([22]).collect();
        let records = || {
            let mut first = row(1, InventoryRole::Proposed, b"alpha");
            first.entry.tokens = Some(&left);
            let mut second = row(2, InventoryRole::Proposed, b"beta");
            second.entry.tokens = Some(&right);
            vec![first, second]
        };
        // Inheriting a DACL is insufficient. The host checks for a protected
        // owner-only scratch directory before it creates the file.
        assert!(
            review_families_with_private_scratch(
                records(),
                &[],
                SPILL,
                &ordinary,
                |_, _, _| panic!("unverified scratch accepted")
            )
            .is_err()
        );
        assert_eq!(fs::read_dir(&ordinary)?.count(), 0);
        fs::remove_dir(&ordinary)?;

        let mut observed = false;
        let error = review_families_with_private_scratch(
            records(),
            &[],
            SPILL,
            &path,
            |first, second, reason| {
                observed = true;
                assert_eq!((*first, *second), (1, 2));
                assert!(matches!(reason, JoinReason::Shingles(_)));
                Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"))
            },
        )
        .unwrap_err();
        assert!(observed);
        assert!(matches!(
            error.get_ref().and_then(|error| error.downcast_ref::<ShinglePairError>()),
            Some(ShinglePairError::Visitor(error)) if error.kind() == io::ErrorKind::Interrupted
        ));
        assert_eq!(fs::read_dir(&path)?.count(), 0);
        let mut joins = Vec::new();
        review_families_with_private_scratch(records(), &[], SPILL, &path, |first, second, _| {
            joins.push((*first, *second));
            Ok(())
        })?;
        assert_eq!(joins, [(1, 2)]);
        assert_eq!(fs::read_dir(&path)?.count(), 0);
        let identity = directory.identity();
        drop(directory);
        nacre_host::publish::remove_entry(nacre_host::publish::Entry::open(
            &parent,
            &name.to_os_string(),
            identity,
        )?)?;
        Ok(())
    }

    #[test]
    fn pilot_families_exact_source_and_loss_streams() -> io::Result<()> {
        let streams: Vec<Vec<u32>> = (0..5)
            .map(|id| (1..=14).map(|token| 100 * id + token).collect())
            .collect();
        let [common, left_loss, left_source, right_loss, right_source] = streams.as_slice() else {
            unreachable!();
        };
        let mut file = scratch(false)?;
        for (budget, spill) in [(MEMORY, false), (SPILL, true)] {
            for (name, first_loss, first_source, second_loss, second_source) in [
                ("distinct", left_loss, left_source, right_loss, right_source),
                ("loss/loss", common, left_source, common, right_source),
                ("source/loss", left_loss, common, common, right_source),
                ("loss/source", common, left_source, right_loss, common),
                ("source/source", left_loss, common, right_loss, common),
            ] {
                let mut first = row(1, InventoryRole::Proposed, b"first raw fixture");
                first.entry.rendering = Some(b"first rendered fixture");
                first.entry.tokens = Some(first_loss);
                let first_sources = [first_source.as_slice()];
                first.source_tokens = &first_sources;
                first.candidate = loss(0, 1);

                let mut second = row(2, InventoryRole::Retained, b"second raw fixture");
                second.entry.rendering = Some(b"second rendered fixture");
                second.entry.tokens = Some(second_loss);
                let second_sources = [second_source.as_slice()];
                second.source_tokens = &second_sources;
                second.candidate = loss(0, 2);

                let review = review_families(
                    vec![first, second],
                    &[],
                    budget,
                    spill.then_some(&mut file),
                    |_, _, _| panic!("unexpected join for {name}"),
                )?;
                if name == "distinct" {
                    assert_eq!(passed(review).len(), 2);
                } else {
                    assert_eq!(
                        review,
                        FamilyReview::Blocked(FamilyBlock::ExactCopyCheck),
                        "{name}"
                    );
                }
            }

            let sources = [common.as_slice(), common.as_slice()];
            let history = || {
                let mut retained = row(1, InventoryRole::Retained, b"historical original");
                retained.entry.tokens = Some(common);
                retained.source_tokens = &sources;
                retained.candidate = loss(0, 1);
                let mut retired = row(1, InventoryRole::Retired, b"historical original");
                retired.entry.tokens = Some(common);
                retired.source_tokens = &sources;
                [retained, retired]
            };
            let families = passed(review_families(
                history().into(),
                &[],
                budget,
                spill.then_some(&mut file),
                |_, _, _| panic!("joined a historical entry with itself"),
            )?);
            assert_eq!(families.len(), 1);
            assert_eq!(families[0].members, [1]);
            assert!(!families[0].fresh);

            let mut third = row(2, InventoryRole::Proposed, b"new original");
            third.source_tokens = &sources;
            let [retained, retired] = history();
            assert_eq!(
                review_families(
                    vec![retained, retired, third],
                    &[],
                    budget,
                    spill.then_some(&mut file),
                    |_, _, _| panic!("joined exact historical content"),
                )?,
                FamilyReview::Blocked(FamilyBlock::ExactCopyCheck)
            );
        }
        Ok(())
    }

    #[test]
    fn pilot_families_shingle_work_and_workspace_limits() -> io::Result<()> {
        use find_shingle_pairs::ShinglePairError;

        for count in [512u32, 1_024, 2_048] {
            let input: Vec<_> = (0..count)
                .map(|id| {
                    let tokens: Vec<_> = (0..13).chain(13 + 9 * id..22 + 9 * id).collect();
                    (format!("distinct original {id}"), tokens)
                })
                .collect();
            let sources: Vec<_> = input
                .iter()
                .map(|(_, tokens)| [tokens.as_slice()])
                .collect();
            let records = || {
                input
                    .iter()
                    .zip(&sources)
                    .enumerate()
                    .map(|(id, ((original, _), source_tokens))| FamilyRecord {
                        entry: InventoryEntry {
                            id,
                            role: InventoryRole::Proposed,
                            original: Some(original.as_bytes()),
                            rendering: None,
                            tokens: None,
                        },
                        additional_originals: &[],
                        source_tokens,
                        provenance: FamilyProvenance::Cleared,
                        project: None,
                        candidate: None,
                    })
                    .collect()
            };
            let review = |budget| {
                review_families(records(), &[], budget, None, |_, _, _| {
                    panic!("22-ID streams with only one common shingle must stay separate")
                })
            };
            // The common prefix causes one posting visit and intersection
            // check per pair, even though no pair meets either threshold.
            let count = u64::from(count);
            let work = 11 * count + count * (count - 1);
            let budget = FamilyBudget {
                pair_bytes: 0,
                work,
                ..MEMORY
            };
            let error = review(FamilyBudget {
                work: 100_000,
                ..budget
            })
            .unwrap_err();
            assert!(matches!(
                error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<ShinglePairError>()),
                Some(ShinglePairError::WorkBudget)
            ));
            let error = review(FamilyBudget {
                work: work - 1,
                ..budget
            })
            .unwrap_err();
            assert!(matches!(
                error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<ShinglePairError>()),
                Some(ShinglePairError::WorkBudget)
            ));
            let error = review(FamilyBudget {
                workspace_bytes: 256 * count as usize,
                ..budget
            })
            .unwrap_err();
            assert!(matches!(
                error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<ShinglePairError>()),
                Some(ShinglePairError::Search(_))
            ));
            assert!(
                error
                    .to_string()
                    .contains("incomplete review: workspace budget exhausted")
            );
            for supply in [work, work + 1] {
                let output = review(FamilyBudget {
                    work: supply,
                    ..budget
                })?;
                let observed = matches!(output, FamilyReview::Passed(families) if families.len() as u64 == count);
                println!(
                    "family work={supply} units demand={work} expected=true observed={observed}"
                );
                assert!(observed);
            }
        }
        Ok(())
    }

    #[test]
    fn pilot_families_independent_storage_budgets() -> io::Result<()> {
        use super::super::KEY_BYTES;

        let records = || {
            vec![
                row(1, InventoryRole::Proposed, b"alpha"),
                row(2, InventoryRole::Proposed, b"beta"),
            ]
        };
        let review = |budget, scratch: Option<&mut File>| {
            review_families(records(), &[], budget, scratch, |_, _, _| {
                panic!("unrelated records joined")
            })
        };
        assert_eq!(passed(review(MEMORY, None)?).len(), 2);

        let demand = 2 * KEY_BYTES;
        for index_bytes in [demand - 1, demand, demand + 1] {
            let budget = FamilyBudget {
                index_bytes,
                ..MEMORY
            };
            let expected = index_bytes >= demand;
            let observed = review(budget, None);
            println!("family index={index_bytes} bytes expected={expected} observed={observed:?}");
            assert_eq!(observed.is_ok(), expected);
            let mut file = scratch(false)?;
            assert_eq!(passed(review(budget, Some(&mut file))?).len(), 2);
            assert_eq!(
                file.metadata()?.len(),
                if expected { 0 } else { demand as u64 }
            );
        }

        let (mut low, mut high) = (0, 1);
        while review(
            FamilyBudget {
                workspace_bytes: high,
                ..MEMORY
            },
            None,
        )
        .is_err()
        {
            low = high;
            high *= 2;
        }
        while low + 1 < high {
            let middle = low + (high - low) / 2;
            if review(
                FamilyBudget {
                    workspace_bytes: middle,
                    ..MEMORY
                },
                None,
            )
            .is_ok()
            {
                high = middle;
            } else {
                low = middle;
            }
        }
        for workspace_bytes in [high - 1, high, high + 1] {
            let expected = workspace_bytes >= high;
            let observed = review(
                FamilyBudget {
                    workspace_bytes,
                    ..MEMORY
                },
                None,
            );
            println!(
                "family workspace={workspace_bytes} bytes expected={expected} observed={observed:?}"
            );
            assert_eq!(observed.is_ok(), expected);
        }
        Ok(())
    }

    fn transitive_and_representatives() -> io::Result<()> {
        let mut originals = [
            &b" raw source a "[..],
            b"\traw source b",
            b"raw source c\r\n",
            b"raw  source d",
            b"raw\rsource e",
            b" raw source f ",
        ];
        originals.sort_unstable_by_key(|data| blob(data));
        let near_a: Vec<u32> = (1..=16).collect();
        let near_b: Vec<u32> = (1..=17).collect();
        let distant: Vec<u32> = (40..=60).collect();
        let sources_a = [near_a.as_slice()];
        let sources_c = [distant.as_slice()];
        assert_eq!(
            find_shingle_pairs(vec![(1, &near_a), (2, &near_b[..]), (3, &distant[..])])?,
            [(1, 2)]
        );
        let make = |ids: &[u8]| {
            ids.iter()
                .map(|&id| match id {
                    1 => {
                        let mut record = row(id, InventoryRole::Proposed, originals[4]);
                        record.source_tokens = &sources_a;
                        record.candidate = loss(0, 3);
                        record
                    }
                    2 => {
                        let mut record = row(id, InventoryRole::Retained, originals[2]);
                        record.entry.tokens = Some(&near_b);
                        record.candidate = loss(0, 9);
                        record
                    }
                    3 => {
                        let mut record = row(id, InventoryRole::Retired, originals[0]);
                        record.source_tokens = &sources_c;
                        record
                    }
                    5 => {
                        let mut record = row(id, InventoryRole::Retained, originals[1]);
                        record.candidate = loss(0, 7);
                        record
                    }
                    6 => row(id, InventoryRole::Retired, originals[3]),
                    7 | 8 | 10 => {
                        let data: &[u8] = match id {
                            7 => b"dataset:shared project:alpha branch 1",
                            8 => b"dataset:shared project:alpha branch 2",
                            _ => b"dataset:shared project:alpha unused branch",
                        };
                        let mut record = row(id, InventoryRole::Proposed, data);
                        record.project = Some([70; 32]);
                        if id != 10 {
                            record.candidate = Some(FamilyCandidate::Behavior { kind: 7 });
                        }
                        record
                    }
                    9 => {
                        let mut record =
                            row(id, InventoryRole::Training, b"dataset:shared project:beta");
                        record.project = Some([90; 32]);
                        record
                    }
                    _ => unreachable!(),
                })
                .collect::<Vec<_>>()
        };

        let earlier = [
            link(2, 3, Relationship::Translation),
            link(5, 6, Relationship::AlternativeBranch),
        ];
        let review = review_families(
            make(&[2, 3, 5, 6]),
            &earlier,
            MEMORY,
            None,
            |_, _, _| Ok(()),
        )?;
        let old = passed(review);
        assert_eq!(
            old.iter()
                .map(|family| (&family.members, family.label, family.fresh))
                .collect::<Vec<_>>(),
            [
                (&vec![2, 3], blob(originals[0]), false),
                (&vec![5, 6], blob(originals[1]), false)
            ]
        );
        assert_ne!(blob(originals[0]), comparison_id(originals[0]).unwrap());

        let mut links = Vec::from(earlier);
        links.extend([
            link(1, 5, Relationship::RepositoryTask),
            link(6, 5, Relationship::Revision),
            link(2, 3, Relationship::SameWork),
            link(7, 8, Relationship::ConversationTree),
            link(7, 8, Relationship::RelatedTemplate),
            link(8, 7, Relationship::RelatedTemplate),
        ]);
        let mut evidence = Vec::new();
        let report = review_families(
            make(&[1, 2, 3, 5, 6, 7, 8, 9, 10]),
            &links,
            MEMORY,
            None,
            |&a, &b, reason| {
                evidence.push((a, b, reason));
                Ok(())
            },
        )?;
        assert!(report.passed());
        assert_eq!(
            evidence,
            [
                (1, 5, JoinReason::Custodian(Relationship::RepositoryTask)),
                (2, 3, JoinReason::Custodian(Relationship::SameWork)),
                (2, 3, JoinReason::Custodian(Relationship::Translation)),
                (5, 6, JoinReason::Custodian(Relationship::Revision)),
                (5, 6, JoinReason::Custodian(Relationship::AlternativeBranch)),
                (7, 8, JoinReason::Custodian(Relationship::RelatedTemplate)),
                (7, 8, JoinReason::Custodian(Relationship::ConversationTree)),
                (
                    1,
                    2,
                    JoinReason::Shingles(ShingleReason {
                        jaccard: true,
                        containment: true
                    })
                ),
            ]
        );

        links.rotate_left(3);
        links.reverse();
        for edge in &mut links {
            std::mem::swap(&mut edge.first, &mut edge.second);
        }
        let mut spilled = Vec::new();
        let reversed = review_families(
            make(&[9, 8, 1, 10, 5, 3, 2, 7, 6]),
            &links,
            SPILL,
            Some(&mut scratch(false)?),
            |&a, &b, reason| {
                spilled.push((a, b, reason));
                Ok(())
            },
        )?;
        assert_eq!(report, reversed);
        assert_eq!(evidence, spilled);

        let families = passed(report);
        assert_eq!(families.len(), 4);
        assert!(
            families
                .windows(2)
                .all(|pair| pair[0].label < pair[1].label)
        );
        let family = |id| families.iter().find(|f| f.members.contains(&id)).unwrap();
        assert_eq!(
            *family(1),
            Family {
                label: blob(originals[0]),
                members: vec![1, 2, 3, 5, 6],
                representative: Some(FamilyRepresentative::Loss {
                    kind: 0,
                    member: 1,
                    document: [3; 32]
                }),
                fresh: false,
            }
        );
        assert_eq!(
            *family(7),
            Family {
                label: blob(b"dataset:shared project:alpha branch 1")
                    .min(blob(b"dataset:shared project:alpha branch 2")),
                members: vec![7, 8],
                representative: Some(FamilyRepresentative::Behavior {
                    kind: 7,
                    variants: vec![7, 8]
                }),
                fresh: true,
            }
        );
        assert_eq!(family(9).members, [9]);
        assert!(!family(9).fresh);
        assert_eq!(family(10).members, [10]);
        Ok(())
    }

    fn blocked_reviews() -> io::Result<()> {
        use InventoryRole::*;
        let review = |records, links: &[FamilyLink<u8>]| {
            review_families(records, links, MEMORY, None, |_, _, _| Ok(()))
        };
        let related = [link(1, 2, Relationship::Translation)];
        let catalog = || row(1, Proposed, b"proposed source");
        assert_eq!(
            review(vec![catalog()], &related)?,
            FamilyReview::Blocked(FamilyBlock::UnknownLink)
        );

        let mut unresolved = catalog();
        unresolved.provenance = FamilyProvenance::Unresolved;
        assert_eq!(
            review(vec![unresolved], &[])?,
            FamilyReview::Blocked(FamilyBlock::UnresolvedProvenance)
        );
        let mut fixture = catalog();
        fixture.provenance = FamilyProvenance::ExcludedFixture;
        assert_eq!(
            review(vec![fixture], &[])?,
            FamilyReview::Blocked(FamilyBlock::ExcludedFixture)
        );

        let mut excluded = row(2, Excluded, b"excluded fixture");
        excluded.provenance = FamilyProvenance::ExcludedFixture;
        assert!(review(vec![catalog(), excluded], &[])?.passed());
        assert_eq!(
            review(
                vec![catalog(), row(2, Excluded, b"excluded fixture")],
                &related
            )?,
            FamilyReview::Blocked(FamilyBlock::ExcludedFixture)
        );
        let fixture_tokens = [&[7u32; 13][..]];
        let near_fixture_tokens = [&[7u32; 14][..]];
        let mut proposal = catalog();
        proposal.source_tokens = &near_fixture_tokens;
        let mut excluded = row(2, Excluded, b"excluded fixture");
        excluded.source_tokens = &fixture_tokens;
        assert_eq!(
            review(vec![proposal, excluded], &[])?,
            FamilyReview::Blocked(FamilyBlock::ExcludedFixture)
        );
        let mut exact = row(2, Excluded, b"excluded fixture");
        exact.entry.rendering = Some(b"\tproposed\r\nsource ");
        assert_eq!(
            review(vec![catalog(), exact], &[])?,
            FamilyReview::Blocked(FamilyBlock::ExactCopyCheck)
        );
        let exact_tokens = [&[1, 2, 3][..], &[1, 2, 3][..]];
        let mut a = catalog();
        a.entry.tokens = Some(exact_tokens[0]);
        let mut b = row(2, Training, b"other text");
        b.entry.tokens = Some(exact_tokens[1]);
        assert_eq!(
            review(vec![a, b], &[])?,
            FamilyReview::Blocked(FamilyBlock::ExactCopyCheck)
        );

        let historical = || row(1, Retained, b"proposed source");
        assert_eq!(
            review(vec![catalog(), historical()], &[])?,
            FamilyReview::Blocked(FamilyBlock::ExactCopyCheck)
        );
        let mut prior = historical();
        prior.candidate = loss(0, 9);
        let same_record = row(1, Retired, b"proposed source");
        let retained = passed(review(vec![same_record, prior], &[])?);
        assert_eq!(retained[0].members, [1]);
        assert!(!retained[0].fresh);
        assert_eq!(
            retained[0].representative,
            Some(FamilyRepresentative::Loss {
                kind: 0,
                member: 1,
                document: [9; 32]
            })
        );
        let mut wrong_project = row(1, Retired, b"proposed source");
        wrong_project.project = Some([20; 32]);
        assert_eq!(
            review(vec![historical(), wrong_project], &[])?,
            FamilyReview::Blocked(FamilyBlock::InconsistentHistory)
        );

        let project = [42; 32];
        let roles = [Proposed, Training, Control, Audit];
        for (index, left) in roles.into_iter().enumerate() {
            for right in roles[index + 1..].iter().copied() {
                let mut a = row(1, left, b"first split");
                let mut b = row(2, right, b"other split");
                b.project = Some(project);
                assert_eq!(
                    review(vec![a, b], &related)?,
                    FamilyReview::Blocked(FamilyBlock::FamilyOverlap)
                );

                a = row(1, left, b"first split");
                b = row(2, right, b"other split");
                a.project = Some(project);
                b.project = Some(project);
                assert_eq!(
                    review(vec![b, a], &[])?,
                    FamilyReview::Blocked(FamilyBlock::ProjectOverlap(project))
                );
            }
        }
        let chain = [
            link(1, 2, Relationship::Translation),
            link(2, 3, Relationship::ConversationTree),
        ];
        assert_eq!(
            review(
                vec![
                    catalog(),
                    row(2, Retired, b"retired sibling"),
                    row(3, Audit, b"blind sibling")
                ],
                &chain
            )?,
            FamilyReview::Blocked(FamilyBlock::FamilyOverlap)
        );

        let a = || {
            let mut record = catalog();
            record.candidate = loss(0, 99);
            record
        };
        let mut b = row(2, Retained, b"other kind");
        b.candidate = loss(1, 1);
        let label = blob(b"proposed source").min(blob(b"other kind"));
        assert_eq!(
            review(vec![a(), b], &related)?,
            FamilyReview::Blocked(FamilyBlock::CrossKind(label))
        );
        let mut b = row(2, Retained, b"other kind");
        b.candidate = Some(FamilyCandidate::Behavior { kind: 7 });
        assert_eq!(
            review(vec![a(), b], &related)?,
            FamilyReview::Blocked(FamilyBlock::CrossKind(label))
        );
        let mut b = row(2, Retained, b"other kind");
        b.candidate = loss(7, 1);
        assert_eq!(
            review(vec![a(), b], &related)?,
            FamilyReview::Blocked(FamilyBlock::InvalidCandidate)
        );
        let reviewed = passed(review(
            vec![a(), row(2, Retained, b"other kind")],
            &related,
        )?);
        assert_eq!(reviewed[0].members, [1, 2]);
        assert_eq!(
            reviewed[0].representative,
            Some(FamilyRepresentative::Loss {
                kind: 0,
                member: 1,
                document: [99; 32]
            })
        );

        let mut missing = catalog();
        missing.entry.original = None;
        missing.entry.rendering = Some(b"rendered without original");
        assert_eq!(
            review(vec![missing], &[])?,
            FamilyReview::Blocked(FamilyBlock::InvalidOriginal)
        );
        Ok(())
    }

    fn matches_reachability() -> io::Result<()> {
        let originals = [&b"A"[..], b"B", b"C", b"D", b"E"];
        let rows = 0..originals.len();
        let pairs = rows
            .clone()
            .flat_map(|a| (a + 1..rows.end).map(move |b| (a, b)))
            .collect::<Vec<_>>();
        for mask in 0..1 << pairs.len() {
            let mut reachable = [[false; 5]; 5];
            let mut links = Vec::new();
            for a in rows.clone() {
                reachable[a][a] = true;
            }
            for (bit, &(a, b)) in pairs.iter().enumerate() {
                if mask & (1 << bit) != 0 {
                    reachable[a][b] = true;
                    reachable[b][a] = true;
                    links.push(link(b as u8, a as u8, Relationship::SameWork));
                }
            }
            for middle in rows.clone() {
                for a in rows.clone() {
                    for b in rows.clone() {
                        reachable[a][b] |= reachable[a][middle] && reachable[middle][b];
                    }
                }
            }
            let records = rows
                .clone()
                .rev()
                .map(|a| row(a as u8, InventoryRole::Proposed, originals[a]))
                .collect();
            let families = passed(review_families(
                records,
                &links,
                MEMORY,
                None,
                |_, _, _| Ok(()),
            )?);
            for a in rows.clone() {
                let expected_members = rows
                    .clone()
                    .filter(|&b| reachable[a][b])
                    .map(|id| id as u8)
                    .collect::<Vec<_>>();
                let family = families
                    .iter()
                    .find(|f| f.members.contains(&(a as u8)))
                    .unwrap();
                assert_eq!(family.members, expected_members, "graph {mask}, entry {a}");
                assert_eq!(
                    family.label,
                    expected_members
                        .iter()
                        .map(|&id| blob(originals[id as usize]))
                        .min()
                        .unwrap(),
                    "graph {mask}, entry {a}"
                );
            }
        }
        Ok(())
    }

    fn scratch_and_dense_pairs() -> io::Result<()> {
        for count in [2, 3] {
            let rows = || {
                [&b"first"[..], b"second", b"third"]
                    .into_iter()
                    .take(count)
                    .enumerate()
                    .map(|(id, data)| row(id as u8, InventoryRole::Proposed, data).entry)
                    .collect()
            };
            assert_eq!(
                check_exact_copies_with_budget(rows(), 0, Some(&mut scratch(false)?))?
                    .unwrap()
                    .proposed_ids(),
                &(0..count as u8).collect::<Vec<_>>()
            );
            let err = check_exact_copies_with_budget(rows(), 0, Some(&mut scratch(true)?))
                .err()
                .unwrap();
            super::super::assert_append_rejected(&err, "comparison scratch uses append mode");
        }

        let originals = (0..34)
            .map(|id| format!("distinct original {id}"))
            .collect::<Vec<_>>();
        let tokens: Vec<Vec<u32>> = (0..34)
            .map(|id| (0..31).chain([100 + id]).collect())
            .collect();
        let sources: Vec<_> = tokens.iter().map(|tokens| [tokens.as_slice()]).collect();
        let rows = || {
            originals
                .iter()
                .enumerate()
                .map(|(id, original)| {
                    let mut record = row(id as u8, InventoryRole::Proposed, original.as_bytes());
                    record.source_tokens = &sources[id];
                    record
                })
                .collect()
        };

        let mut visited = Vec::new();
        let families = passed(review_families(
            rows(),
            &[],
            SPILL,
            Some(&mut scratch(false)?),
            |&a, &b, reason| {
                assert_eq!(
                    reason,
                    JoinReason::Shingles(ShingleReason {
                        jaccard: true,
                        containment: true
                    })
                );
                visited.push((a, b));
                Ok(())
            },
        )?);
        assert_eq!(
            visited,
            (0..34)
                .flat_map(|a| (a + 1..34).map(move |b| (a, b)))
                .collect::<Vec<_>>()
        );
        assert_eq!(families.len(), 1);
        assert_eq!(families[0].members, (0..34).collect::<Vec<_>>());

        let budget = FamilyBudget {
            pair_bytes: 0,
            ..MEMORY
        };
        let err = review_families(rows(), &[], budget, None, |_, _, _| {
            panic!("partial pair list")
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "shingle pair output needs scratch space");
        let err = review_families(rows(), &[], SPILL, Some(&mut scratch(false)?), |_, _, _| {
            Err(io::Error::other("private evidence file full"))
        })
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "shingle pair visitor: private evidence file full"
        );
        Ok(())
    }

    pub(super) fn run() -> io::Result<()> {
        transitive_and_representatives()?;
        blocked_reviews()?;
        matches_reachability()?;
        scratch_and_dense_pairs()?;
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn pilot_families_transitive_splits() -> io::Result<()> {
    tests::run()
}
