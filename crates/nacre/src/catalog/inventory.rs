//! Private reconciliation before the offline catalog build.

use std::{
    array,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, Write},
    path::Path,
};

#[cfg(windows)]
use std::os::windows::{fs::OpenOptionsExt, io::AsHandle};
#[cfg(unix)]
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
};

use nacre_codec::Hash;
use nacre_exam::{
    Error, Result,
    offline::{
        FamilyCandidate, FamilyLink, FamilyProvenance, FamilyRecord, InventoryRole, JoinReason,
        Relationship,
    },
};
use nacre_text::Tokenizer;

use super::build::{
    CatalogLimits, CatalogRecord, ReviewBudget, ReviewError, ReviewInput, ReviewedCatalog,
    ScratchDisk, SuiteHistory, SuiteProblem, review_catalog, review_catalog_with_history,
    source_originals, suite_entries, suite_exemptions,
};

use super::prefixes::{self, Exemption};

const ROLES: usize = 7;

fn role_index(role: InventoryRole) -> usize {
    match role {
        InventoryRole::Proposed => 0,
        InventoryRole::Retained => 1,
        InventoryRole::Retired => 2,
        InventoryRole::Training => 3,
        InventoryRole::Control => 4,
        InventoryRole::Audit => 5,
        InventoryRole::Excluded => 6,
    }
}

fn historical(role: usize) -> bool {
    role == role_index(InventoryRole::Retained) || role == role_index(InventoryRole::Retired)
}

fn relationship_tag(relationship: Relationship) -> u8 {
    match relationship {
        Relationship::SameWork => 0,
        Relationship::Revision => 1,
        Relationship::Translation => 2,
        Relationship::RelatedTemplate => 3,
        Relationship::AlternativeBranch => 4,
        Relationship::ConversationTree => 5,
        Relationship::RepositoryTask => 6,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Roster {
    pub(crate) count: usize,
    pub(crate) digest: Hash,
}

/// Local references only. Every role, including an empty role, needs a roster.
/// Typed preimages commit the original bytes, provenance Blobs, derived
/// renderings and complete committed IDs of the catalog rows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Manifest {
    pub(crate) roles: [Option<Roster>; ROLES],
    pub(crate) links: Roster,
    pub(crate) objects: Roster,
    pub(crate) forms: Hash,
    pub(crate) suites: Roster,
    pub(crate) lineage: Option<LineageSeal>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct LineageSeal {
    pub(crate) predecessor: Option<Hash>,
    pub(crate) contents: Hash,
    pub(crate) exemptions: Option<Roster>,
    pub(crate) source_originals: Option<Roster>,
}

impl Manifest {
    pub(crate) fn revision(&self) -> Result<Hash> {
        let mut digest = Digest::new(match self.lineage {
            Some(LineageSeal {
                source_originals: Some(_),
                ..
            }) => 16,
            Some(LineageSeal {
                exemptions: Some(_),
                ..
            }) => 14,
            Some(_) => 13,
            None => 0,
        });
        for roster in self.roles {
            digest.roster(roster.ok_or(Error::Invalid("missing inventory role roster"))?);
        }
        digest.roster(self.links);
        digest.roster(self.objects);
        digest.raw(&self.forms);
        // Keep the existing revision for inventories with no suite pins.
        if self.suites.count != 0 {
            digest.roster(self.suites);
        }
        if let Some(lineage) = self.lineage {
            digest.option(lineage.predecessor, |digest, revision| {
                digest.raw(&revision)
            });
            digest.raw(&lineage.contents);
            if let Some(originals) = lineage.source_originals {
                digest.option(lineage.exemptions, Digest::roster);
                digest.roster(originals);
            } else if let Some(exemptions) = lineage.exemptions {
                digest.roster(exemptions);
            }
        }
        Ok(digest.finish())
    }

    fn reconcile(&self, actual: &Self) -> Result<()> {
        for (frozen, observed) in self.roles.iter().zip(actual.roles) {
            let frozen = frozen.ok_or(Error::Invalid("missing inventory role roster"))?;
            let observed = observed.expect("observed role roster");
            if frozen.count != observed.count {
                return Err(Error::Invalid("inventory role count differs"));
            }
            if frozen.digest != observed.digest {
                return Err(Error::Invalid("inventory role contents differ"));
            }
        }
        if self.links != actual.links {
            return Err(Error::Invalid("inventory links differ"));
        }
        if self.objects != actual.objects {
            return Err(Error::Invalid("inventory typed preimages differ"));
        }
        if self.forms != actual.forms {
            return Err(Error::Invalid("inventory form review differs"));
        }
        if self.suites != actual.suites {
            return Err(Error::Invalid("inventory suite pins differ"));
        }
        if self.lineage != actual.lineage {
            return Err(Error::Invalid("inventory lineage differs"));
        }
        Ok(())
    }
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OriginFinding {
    Human = 0,
    EligibleOpen = 1,
    DeveloperOutput = 2,
    Fixture = 3,
    Inseparable = 4,
    Unknown = 5,
}

/// The finding and underlying evidence cover the whole row, including all
/// source streams and any derived material. The evidence is private.
#[derive(Clone, Copy)]
pub(crate) struct OriginEvidence<'a> {
    pub(crate) role: InventoryRole,
    pub(crate) member: Hash,
    pub(crate) finding: OriginFinding,
    pub(crate) record: &'a [u8],
}

pub(crate) struct InventoryInput<'a> {
    pub(crate) catalog: ReviewInput<'a>,
    pub(crate) origins: &'a [OriginEvidence<'a>],
}

pub(crate) enum Predecessor<'a, 'h> {
    First,
    Reviewed {
        history: &'h InventoryHistory,
        suites: &'a [SuiteProblem<'a>],
    },
}

impl Predecessor<'_, '_> {
    fn revision(&self) -> Option<Hash> {
        match self {
            Self::First => None,
            Self::Reviewed { history, .. } => Some(history.revision()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SourceRole {
    SourceOnly,
    FormerSuite,
}

pub(crate) struct RetainedSource {
    pub(crate) member: Hash,
    pub(crate) role: SourceRole,
}

pub(crate) struct Lineage<'a, 'h> {
    pub(crate) predecessor: Predecessor<'a, 'h>,
    pub(crate) retained_sources: &'h [RetainedSource],
}

/// Obtained from a successfully reviewed inventory in the custodian domain.
/// A pin commits all its member IDs, the Problem and the extraction recipe.
pub(crate) struct InventoryHistory {
    revision: Hash,
    bindings: Vec<Binding>,
    sources: Vec<(Hash, SourceRole)>,
    source_originals: Vec<(Hash, Hash)>,
}

impl InventoryHistory {
    pub(crate) fn revision(&self) -> Hash {
        self.revision
    }

    #[cfg(test)]
    pub(crate) fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + self.bindings.capacity() * size_of::<Binding>()
            + self.sources.capacity() * size_of::<(Hash, SourceRole)>()
            + self.source_originals.capacity() * size_of::<(Hash, Hash)>()
    }
}

#[derive(Clone, Copy)]
struct Binding {
    pin: Hash,
    revision: Hash,
}

#[derive(Clone, Copy)]
pub(crate) struct InventoryLimits {
    pub(crate) rows: usize,
    pub(crate) content_bytes: usize,
    pub(crate) evidence_bytes: usize,
    pub(crate) retained_bytes: usize,
}

impl InventoryLimits {
    fn rows(&mut self, count: usize) -> Result<()> {
        CatalogLimits::charge(&mut self.rows, count, 1, "inventory reconciliation rows")
    }

    fn content(&mut self, count: usize, width: usize) -> Result<()> {
        CatalogLimits::charge(
            &mut self.content_bytes,
            count,
            width,
            "inventory reconciliation bytes",
        )
    }

    fn evidence(&mut self, bytes: &[u8]) -> Result<()> {
        CatalogLimits::charge(
            &mut self.evidence_bytes,
            bytes.len(),
            1,
            "inventory evidence bytes",
        )?;
        if std::str::from_utf8(bytes).is_ok_and(|text| text.trim().is_empty()) {
            return Err(Error::Invalid("missing inventory evidence"));
        }
        Ok(())
    }

    fn vec<T>(&mut self, count: usize) -> Result<Vec<T>> {
        CatalogLimits::charge(
            &mut self.retained_bytes,
            count,
            size_of::<T>(),
            "inventory retained bytes",
        )?;
        let mut out = Vec::new();
        out.try_reserve_exact(count)
            .map_err(|error| Error::Storage(error.to_string()))?;
        Ok(out)
    }
}

/// A private reference uses length-delimited fields and a local domain. These
/// digests do not enter the published pool or any protocol object.
struct Digest(blake3::Hasher);

impl Digest {
    fn new(tag: u8) -> Self {
        let mut digest = Self(blake3::Hasher::new_derive_key("nacre local inventory v1"));
        digest.tag(tag);
        digest
    }

    fn tag(&mut self, value: u8) {
        self.raw(&[value]);
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    fn count(&mut self, count: usize) {
        self.raw(&(count as u64).to_le_bytes());
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.count(bytes.len());
        self.raw(bytes);
    }

    fn option<T>(&mut self, value: Option<T>, write: impl FnOnce(&mut Self, T)) {
        self.tag(u8::from(value.is_some()));
        if let Some(value) = value {
            write(self, value);
        }
    }

    fn roster(&mut self, roster: Roster) {
        self.count(roster.count);
        self.raw(&roster.digest);
    }

    fn finish(&self) -> Hash {
        *self.0.finalize().as_bytes()
    }

    fn provenance(&mut self, provenance: FamilyProvenance, project: Option<Hash>) {
        self.tag(match provenance {
            FamilyProvenance::Cleared => 0,
            FamilyProvenance::Unresolved => 1,
            FamilyProvenance::ExcludedFixture => 2,
        });
        self.option(project, |digest, id| digest.raw(&id));
    }

    fn tokens(&mut self, ids: &[u32], limits: &mut InventoryLimits) -> Result<()> {
        limits.content(ids.len(), size_of::<u32>())?;
        self.count(ids.len());
        for id in ids {
            self.raw(&id.to_le_bytes());
        }
        Ok(())
    }
}

fn typed_row(row: &CatalogRecord<'_>, limits: &mut InventoryLimits) -> Result<Hash> {
    if role_index(row.role) > role_index(InventoryRole::Retired) {
        return Err(Error::Invalid("unexpected typed inventory role"));
    }
    limits.rows(row.sources.len())?;
    limits.content(row.sources.len(), size_of::<Hash>())?;
    let mut digest = Digest::new(1);
    digest.provenance(row.provenance, row.project);
    digest.count(row.sources.len());
    for id in row.sources {
        digest.raw(id);
    }
    digest.option(row.document, |digest, id| digest.raw(&id));
    digest.option(row.candidate, |digest, candidate| match candidate {
        FamilyCandidate::Loss { kind, document } => {
            digest.tag(0);
            digest.tag(kind);
            digest.raw(&document);
        }
        FamilyCandidate::Behavior { kind } => {
            digest.tag(1);
            digest.tag(kind);
        }
    });
    Ok(digest.finish())
}

fn external_row(row: &FamilyRecord<'_, Hash>, limits: &mut InventoryLimits) -> Result<Hash> {
    let entry = &row.entry;
    if role_index(entry.role) < role_index(InventoryRole::Training) || row.candidate.is_some() {
        return Err(Error::Invalid(
            "unexpected external inventory role or candidate",
        ));
    }
    // Keep presence and absence in the seal. The inventory re-encodes each
    // supplied original and rendering with the pinned tokenizer, including
    // stores with no recorded IDs.
    let mut digest = Digest::new(2);
    digest.provenance(row.provenance, row.project);
    for stream in [entry.original, entry.rendering] {
        digest.tag(u8::from(stream.is_some()));
        if let Some(bytes) = stream {
            limits.content(bytes.len(), 1)?;
            digest.bytes(bytes);
        }
    }
    limits.rows(row.additional_originals.len())?;
    limits.rows(row.source_tokens.len())?;
    digest.count(row.additional_originals.len());
    for original in row.additional_originals {
        limits.content(original.len(), 1)?;
        digest.bytes(original);
    }
    digest.count(row.source_tokens.len());
    for ids in row.source_tokens {
        digest.tokens(ids, limits)?;
    }
    digest.tag(u8::from(entry.tokens.is_some()));
    if let Some(ids) = entry.tokens {
        digest.tokens(ids, limits)?;
    }
    Ok(digest.finish())
}

type Member = (usize, Hash);

struct BoundOrigin {
    member: Member,
    finding: OriginFinding,
    digest: Hash,
    seen: bool,
}

fn origins(
    evidence: &[OriginEvidence<'_>],
    limits: &mut InventoryLimits,
) -> Result<Vec<BoundOrigin>> {
    limits.rows(evidence.len())?;
    let mut bound = limits.vec(evidence.len())?;
    for origin in evidence {
        limits.evidence(origin.record)?;
        let mut digest = Digest::new(3);
        digest.tag(origin.finding as u8);
        digest.bytes(origin.record);
        bound.push(BoundOrigin {
            member: (role_index(origin.role), origin.member),
            finding: origin.finding,
            digest: digest.finish(),
            seen: false,
        });
    }
    bound.sort_unstable_by_key(|origin| origin.member);
    if bound
        .windows(2)
        .any(|pair| pair[0].member == pair[1].member)
    {
        return Err(Error::Invalid("repeated inventory origin evidence"));
    }
    Ok(bound)
}

/// Compute the manifest value for inspection and compare it with the
/// independently frozen copy before authorizing a build.
pub(crate) fn inventory_manifest(
    input: &InventoryInput<'_>,
    limits: &mut InventoryLimits,
) -> Result<Manifest> {
    manifest_and_pins(input, limits, |pin, _| pin, |pin| *pin).map(|(manifest, _)| manifest)
}

fn manifest_and_pins<T>(
    input: &InventoryInput<'_>,
    limits: &mut InventoryLimits,
    entry: impl FnMut(Hash, usize) -> T,
    key: impl FnMut(&T) -> Hash,
) -> Result<(Manifest, Vec<T>)> {
    let InventoryInput {
        catalog,
        origins: evidence,
    } = input;
    let mut origins = origins(evidence, limits)?;
    limits.rows(catalog.catalog.len())?;
    limits.rows(catalog.other_splits.len())?;
    let count = catalog
        .catalog
        .len()
        .checked_add(catalog.other_splits.len())
        .ok_or(Error::Limit("inventory reconciliation rows"))?;
    let mut members = limits.vec(count)?;
    let mut bind = |role, id, material| {
        let key = (role_index(role), id);
        let index = origins
            .binary_search_by_key(&key, |origin| origin.member)
            .map_err(|_| Error::Invalid("missing inventory origin evidence"))?;
        let origin = &mut origins[index];
        if role != InventoryRole::Excluded
            && !matches!(
                origin.finding,
                OriginFinding::Human | OriginFinding::EligibleOpen
            )
        {
            return Err(Error::Invalid("ineligible inventory origin"));
        }
        origin.seen = true;
        members.push((key, material, origin.digest));
        Ok::<_, Error>(())
    };
    for row in catalog.catalog {
        bind(row.role, row.id, typed_row(row, limits)?)?;
    }
    for row in &catalog.other_splits {
        bind(row.entry.role, row.entry.id, external_row(row, limits)?)?;
    }
    if origins.iter().any(|origin| !origin.seen) {
        return Err(Error::Invalid("extra inventory origin evidence"));
    }
    members.sort_unstable();
    for pair in members.windows(2) {
        let ((role, _), _, _) = pair[0];
        if pair[0].0 == pair[1].0 && !(historical(role) && pair[0] == pair[1]) {
            return Err(Error::Invalid("repeated conflicting inventory member"));
        }
    }

    let mut digests: [Digest; ROLES] = array::from_fn(|role| {
        let mut digest = Digest::new(4);
        digest.tag(role as u8);
        digest
    });
    let mut counts = [0; ROLES];
    for ((role, id), row, origin) in members {
        counts[role] += 1;
        digests[role].raw(&id);
        digests[role].raw(&row);
        digests[role].raw(&origin);
    }

    let links = link_roster(catalog.links, limits)?;
    limits.rows(catalog.preimages.len())?;
    let mut objects = Digest::new(5);
    for (key, wire) in catalog.preimages {
        limits.content(wire.len(), 1)?;
        objects.tag(key.kind as u8);
        objects.raw(&key.id);
        objects.bytes(wire);
    }

    let mut forms = Digest::new(6);
    forms.tag(u8::from(catalog.forms.is_some()));
    if let Some(reviews) = &catalog.forms {
        limits.rows(reviews.documents.len())?;
        limits.rows(reviews.approved_generators.len())?;
        forms.count(reviews.documents.len());
        for (id, form) in reviews.documents {
            forms.raw(id);
            forms.tag(form.document.kind as u8);
            forms.raw(&form.document.id);
            forms.tag(form.kind);
        }
        forms.count(reviews.approved_generators.len());
        for generator in reviews.approved_generators {
            limits.content(generator.model.len(), 1)?;
            limits.evidence(generator.open_weight_evidence.as_bytes())?;
            forms.bytes(generator.model.as_bytes());
            forms.bytes(generator.open_weight_evidence.as_bytes());
        }
    }

    let mut keys = key;
    let pins = suite_pins(catalog.suites, limits, entry, &mut keys)?;
    let roster = pinned_roster(pins.iter().map(&mut keys), pins.len());
    let manifest = Manifest {
        roles: array::from_fn(|role| {
            Some(Roster {
                count: counts[role],
                digest: digests[role].finish(),
            })
        }),
        links,
        objects: Roster {
            count: catalog.preimages.len(),
            digest: objects.finish(),
        },
        forms: forms.finish(),
        suites: roster,
        lineage: None,
    };
    Ok((manifest, pins))
}

fn pinned_roster(pins: impl Iterator<Item = Hash>, count: usize) -> Roster {
    let mut digest = Digest::new(11);
    for pin in pins {
        digest.raw(&pin);
    }
    Roster {
        count,
        digest: digest.finish(),
    }
}

fn suite_pins<T>(
    suites: &[SuiteProblem<'_>],
    limits: &mut InventoryLimits,
    mut entry: impl FnMut(Hash, usize) -> T,
    key: impl FnMut(&T) -> Hash,
) -> Result<Vec<T>> {
    limits.rows(suites.len())?;
    let mut pins = limits.vec(suites.len())?;
    for (index, suite) in suites.iter().enumerate() {
        pins.push(entry(suite_pin(suite, limits)?, index));
    }
    pins.sort_unstable_by_key(key);
    Ok(pins)
}

/// Identify the exact archive bound to an approval revision.
pub(crate) fn suite_pin(suite: &SuiteProblem<'_>, limits: &mut InventoryLimits) -> Result<Hash> {
    let review = suite.review;
    let mut digest = Digest::new(10);
    digest.tag(review.problem.kind as u8);
    digest.raw(&review.problem.id);
    limits.content(suite.wire.len(), 1)?;
    digest.bytes(&suite.wire);
    limits.content(review.recipes.len(), 1)?;
    digest.bytes(review.recipes);
    limits.rows(review.variants.len())?;
    digest.count(review.variants.len());
    for variant in review.variants {
        digest.raw(&variant.id);
        limits.rows(variant.sources.len())?;
        limits.content(variant.sources.len(), size_of::<Hash>())?;
        digest.count(variant.sources.len());
        for source in variant.sources {
            digest.raw(source);
        }
    }
    Ok(digest.finish())
}

struct PreparedLineage<'a, 'h> {
    predecessor: Option<&'h InventoryHistory>,
    bindings: &'h [Binding],
    archived: Vec<(Hash, &'a SuiteProblem<'a>)>,
    sources: Vec<(Hash, SourceRole)>,
    source_originals: Vec<(Hash, Hash)>,
}

impl<'a, 'h> PreparedLineage<'a, 'h> {
    fn new(lineage: &Lineage<'a, 'h>, limits: &mut InventoryLimits) -> Result<Self> {
        let (predecessor, suites) = match lineage.predecessor {
            Predecessor::First => (None, &[][..]),
            Predecessor::Reviewed { history, suites } => (Some(history), suites),
        };
        // Charge every predecessor roster before looking up or sealing a row.
        if let Some(history) = predecessor {
            for (count, width) in [
                (history.bindings.len(), size_of::<Binding>()),
                (history.sources.len(), size_of::<Hash>() + 1),
                (history.source_originals.len(), 2 * size_of::<Hash>()),
            ] {
                limits.rows(count)?;
                limits.content(count, width)?;
            }
        }
        #[cfg(test)]
        if predecessor.is_some() {
            PREDECESSOR_ADMITTED.with(|admitted| admitted.set((limits.rows, limits.content_bytes)));
        }
        let bindings = predecessor.map_or(&[][..], |history| history.bindings.as_slice());
        let mut archived = suite_pins(
            suites,
            limits,
            |pin, index| (pin, &suites[index]),
            |one| one.0,
        )?;
        archived.dedup_by_key(|one| one.0);
        limits.rows(lineage.retained_sources.len())?;
        limits.content(lineage.retained_sources.len(), size_of::<Hash>() + 1)?;
        let mut sources = limits.vec(lineage.retained_sources.len())?;
        sources.extend(
            lineage
                .retained_sources
                .iter()
                .map(|one| (one.member, one.role)),
        );
        sources.sort_unstable_by_key(|one| one.0);
        if sources.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(Error::Invalid("repeated retained source classification"));
        }
        let previous = predecessor.map_or(&[][..], |one| one.sources.as_slice());
        for (member, role) in &sources {
            if let Ok(index) = previous.binary_search_by_key(member, |one| one.0)
                && previous[index].1 != *role
            {
                return Err(Error::Invalid("inventory source classification changed"));
            }
        }
        Ok(Self {
            predecessor,
            bindings,
            archived,
            sources,
            source_originals: Vec::new(),
        })
    }

    fn source_members(&self) -> impl Iterator<Item = Hash> {
        let previous = self
            .predecessor
            .map_or(&[][..], |one| one.sources.as_slice());
        previous
            .iter()
            .chain(
                self.sources.iter().filter(|(member, _)| {
                    previous.binary_search_by_key(member, |one| one.0).is_err()
                }),
            )
            .filter_map(|(member, role)| {
                #[cfg(test)]
                SOURCE_CLASSIFICATION_READS.with(|count| count.set(count.get() + 1));
                (*role == SourceRole::SourceOnly).then_some(*member)
            })
    }

    fn bind_source_originals(
        &mut self,
        catalog: &ReviewInput<'_>,
        limits: &mut InventoryLimits,
        preparation: &mut CatalogLimits,
    ) -> Result<Option<Roster>> {
        let previous = self
            .predecessor
            .map_or(&[][..], |one| one.source_originals.as_slice());
        let count = self.source_members().count();
        if count == 0 {
            return Ok(None);
        }
        limits.rows(count)?;
        limits.rows(catalog.catalog.len())?;
        limits.rows(catalog.other_splits.len())?;
        let mut members = limits.vec(count)?;
        members.extend(self.source_members().map(|member| (member, None)));
        members.sort_unstable_by_key(|one| one.0);
        let mut originals = source_originals(catalog.preimages, preparation);
        for row in catalog.catalog {
            let Ok(index) = members.binary_search_by_key(&row.id, |one| one.0) else {
                continue;
            };
            if !historical(role_index(row.role))
                || row.document.is_some()
                || row.candidate.is_some()
            {
                return Err(Error::Invalid("inventory source-only member reused"));
            }
            limits.rows(row.sources.len())?;
            limits.content(row.sources.len(), 2 * size_of::<Hash>())?;
            let mut digest = Digest::new(17);
            digest.count(row.sources.len());
            for &source in row.sources {
                digest.raw(&source);
                digest.raw(&originals(source)?);
            }
            let binding = digest.finish();
            let slot = &mut members[index].1;
            if slot.replace(binding).is_some_and(|prior| prior != binding) {
                return Err(Error::Invalid("inventory source-only originals changed"));
            }
        }
        for row in &catalog.other_splits {
            if members
                .binary_search_by_key(&row.entry.id, |one| one.0)
                .is_ok()
            {
                return Err(Error::Invalid("inventory source-only member reused"));
            }
        }

        let mut bound = limits.vec(count)?;
        let mut digest = Digest::new(18);
        digest.tag(0); // Preserve the sealed encoding for current source bindings.
        for (member, binding) in members {
            let binding = binding.ok_or_else(|| {
                let historical = self.predecessor.is_some_and(|history| {
                    history
                        .sources
                        .binary_search_by_key(&member, |one| one.0)
                        .is_ok()
                });
                Error::Invalid(if historical {
                    "missing historical source-only member"
                } else {
                    "extra retained source classification"
                })
            })?;
            if let Ok(index) = previous.binary_search_by_key(&member, |one| {
                #[cfg(test)]
                SOURCE_BINDING_READS.with(|count| count.set(count.get() + 1));
                one.0
            }) && previous[index].1 != binding
            {
                return Err(Error::Invalid("inventory source-only originals changed"));
            }
            digest.raw(&member);
            digest.raw(&binding);
            bound.push((member, binding));
        }
        self.source_originals = bound;
        Ok(Some(Roster {
            count,
            digest: digest.finish(),
        }))
    }

    fn seal(&self) -> Result<LineageSeal> {
        let mismatch = Error::Invalid("inventory predecessor suite bindings differ");
        if self.archived.len() != self.bindings.len() {
            return Err(mismatch);
        }
        let mut digest = Digest::new(12);
        digest.count(self.archived.len());
        for ((pin, _), binding) in self.archived.iter().zip(self.bindings) {
            #[cfg(test)]
            BINDING_KEY_READS.with(|count| count.set(count.get() + 1));
            if *pin != binding.pin {
                return Err(mismatch);
            }
            digest.raw(pin);
            digest.option(Some(binding.revision), |digest, revision| {
                digest.raw(&revision)
            });
        }
        digest.count(self.sources.len());
        for (member, role) in &self.sources {
            digest.raw(member);
            digest.tag(match role {
                SourceRole::SourceOnly => 0,
                SourceRole::FormerSuite => 1,
            });
        }
        Ok(LineageSeal {
            predecessor: self.predecessor.map(InventoryHistory::revision),
            contents: digest.finish(),
            exemptions: None,
            source_originals: None,
        })
    }

    fn verify_members(
        &self,
        catalog: &[CatalogRecord<'_>],
        limits: &mut InventoryLimits,
    ) -> Result<()> {
        let members = suite_members(self.archived.iter().map(|one| one.1), limits)?;
        limits.rows(catalog.len())?;
        let mut seen = limits.vec(self.sources.len())?;
        seen.resize(self.sources.len(), false);
        let mut archived_seen = limits.vec(members.len())?;
        archived_seen.resize(members.len(), false);
        let previous = self
            .predecessor
            .map_or(&[][..], |one| one.sources.as_slice());
        for row in catalog.iter().filter(|row| row.document.is_none()) {
            let historical = matches!(row.role, InventoryRole::Retired | InventoryRole::Retained);
            let binding = members.binary_search(&row.id).ok();
            if historical && let Some(index) = binding {
                archived_seen[index] = true;
            }
            let prior_role = previous
                .binary_search_by_key(&row.id, |one| one.0)
                .ok()
                .map(|index| previous[index].1);
            if prior_role == Some(SourceRole::SourceOnly)
                && (binding.is_some() || row.candidate.is_some())
            {
                return Err(Error::Invalid("inventory source classification changed"));
            }
            if row.role == InventoryRole::Retired
                && binding.is_none()
                && prior_role != Some(SourceRole::SourceOnly)
            {
                return Err(Error::Invalid("missing reviewed retired suite pin"));
            }
            if historical && row.candidate.is_none() {
                let supplied = self.sources.binary_search_by_key(&row.id, |one| one.0).ok();
                if let Some(index) = supplied {
                    seen[index] = true;
                }
                let role = supplied.map(|index| self.sources[index].1).or(prior_role);
                match (role, binding.is_some()) {
                    (None, _) if row.role == InventoryRole::Retained => {
                        return Err(Error::Invalid("missing retained source classification"));
                    }
                    (Some(SourceRole::FormerSuite), false) => {
                        return Err(Error::Invalid("missing reviewed former suite pin"));
                    }
                    (Some(SourceRole::SourceOnly), true) => {
                        return Err(Error::Invalid("former suite classified as source only"));
                    }
                    _ => {}
                }
            }
        }
        if seen.contains(&false) {
            return Err(Error::Invalid("extra retained source classification"));
        }
        if archived_seen.contains(&false) {
            return Err(Error::Invalid("missing historical suite member"));
        }
        Ok(())
    }

    fn history(
        &mut self,
        current: &[(Hash, usize)],
        revision: Hash,
        limits: &mut InventoryLimits,
    ) -> Result<InventoryHistory> {
        // Count only new bindings. The current roster was sorted for its seal.
        let added = || {
            current.iter().enumerate().filter_map(|(index, (pin, _))| {
                (index == 0 || current[index - 1].0 != *pin)
                    .then_some(*pin)
                    .filter(|pin| {
                        self.bindings
                            .binary_search_by_key(pin, |one| one.pin)
                            .is_err()
                    })
            })
        };
        let mut bindings = limits.vec(checked_row_sum(self.bindings.len(), added().count())?)?;
        bindings.extend_from_slice(self.bindings);
        bindings.extend(added().map(|pin| Binding { pin, revision }));
        bindings.sort_unstable_by_key(|one| one.pin);

        let previous = self
            .predecessor
            .map_or(&[][..], |one| one.sources.as_slice());
        let extra = || {
            self.sources
                .iter()
                .filter(|(member, _)| previous.binary_search_by_key(member, |one| one.0).is_err())
        };
        let mut sources = limits.vec(checked_row_sum(previous.len(), extra().count())?)?;
        sources.extend_from_slice(previous);
        sources.extend(extra().copied());
        sources.sort_unstable_by_key(|one| one.0);

        Ok(InventoryHistory {
            revision,
            bindings,
            sources,
            source_originals: std::mem::take(&mut self.source_originals),
        })
    }
}

fn suite_members<'a>(
    suites: impl Iterator<Item = &'a SuiteProblem<'a>> + Clone,
    limits: &mut InventoryLimits,
) -> Result<Vec<Hash>> {
    let count = suites.clone().try_fold(0, |count, suite| {
        checked_row_sum(count, suite.review.variants.len())
    })?;
    limits.rows(count)?;
    let mut members = limits.vec(count)?;
    for suite in suites {
        members.extend(suite.review.variants.iter().map(|one| one.id));
    }
    members.sort_unstable();
    members.dedup();
    Ok(members)
}

fn checked_row_sum(left: usize, right: usize) -> Result<usize> {
    left.checked_add(right)
        .ok_or(Error::Limit("inventory reconciliation rows"))
}

#[cfg(test)]
thread_local! {
    pub(crate) static BINDING_KEY_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static PREDECESSOR_ADMITTED: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
    pub(crate) static SOURCE_CLASSIFICATION_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static SOURCE_BINDING_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Private review packet. The manifest commits to the actual list supplied here.
pub(crate) struct InventoryReview {
    manifest: Manifest,
    exemptions: Vec<Exemption>,
    declarations: Vec<prefixes::Declaration>,
}

impl InventoryReview {
    pub(crate) fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub(crate) fn exemptions(&self) -> &[Exemption] {
        &self.exemptions
    }

    /// The Plain or Described declaration at each site of the pinned recipes.
    pub(crate) fn declarations(&self) -> &[prefixes::Declaration] {
        &self.declarations
    }
}

pub(crate) fn prepare_inventory_review(
    input: &InventoryInput<'_>,
    lineage: &Lineage<'_, '_>,
    tokenizer: &Tokenizer,
    limits: &mut InventoryLimits,
    preparation: &mut CatalogLimits,
) -> std::result::Result<InventoryReview, ReviewError> {
    prepare_review(input, lineage, tokenizer, limits, preparation, None)
        .map(|(review, _, _)| review)
}

type PreparedReview<'a, 'h> = (InventoryReview, PreparedLineage<'a, 'h>, Vec<(Hash, usize)>);

fn prepare_review<'a, 'h>(
    input: &InventoryInput<'a>,
    lineage: &Lineage<'a, 'h>,
    tokenizer: &Tokenizer,
    limits: &mut InventoryLimits,
    preparation: &mut CatalogLimits,
    mut entries: Option<&mut Vec<prefixes::SuiteComparisons>>,
) -> std::result::Result<PreparedReview<'a, 'h>, ReviewError> {
    let (mut manifest, current) =
        manifest_and_pins(input, limits, |pin, index| (pin, index), |one| one.0)?;
    let mut lineage = PreparedLineage::new(lineage, limits)?;
    let mut seal = lineage.seal()?;
    seal.source_originals = lineage.bind_source_originals(&input.catalog, limits, preparation)?;
    let mut exemptions = Vec::new();
    let mut declarations = Vec::new();
    if let Some(entries) = &mut entries {
        let count = checked_row_sum(input.catalog.suites.len(), lineage.archived.len())?;
        **entries = limits.vec(count)?;
        entries.resize_with(
            input.catalog.suites.len(),
            prefixes::SuiteComparisons::default,
        );
    }
    let mut last = None;
    for &(pin, index) in &current {
        if last == Some(pin) {
            continue;
        }
        last = Some(pin);
        let suite = &input.catalog.suites[index];
        if let Some(entries) = &mut entries {
            suite_entries(
                tokenizer,
                input.catalog.preimages,
                suite,
                preparation,
                &mut entries[index],
                prefixes::ReviewRows {
                    pin,
                    exemptions: &mut exemptions,
                    declarations: Some(&mut declarations),
                },
            )?;
        } else {
            suite_exemptions(
                tokenizer,
                input.catalog.preimages,
                suite,
                preparation,
                prefixes::ReviewRows {
                    pin,
                    exemptions: &mut exemptions,
                    declarations: Some(&mut declarations),
                },
            )?;
        }
    }
    for &(pin, suite) in &lineage.archived {
        if current.binary_search_by_key(&pin, |one| one.0).is_ok() {
            continue;
        }
        if let Some(entries) = &mut entries {
            let mut comparisons = prefixes::SuiteComparisons::default();
            suite_entries(
                tokenizer,
                input.catalog.preimages,
                suite,
                preparation,
                &mut comparisons,
                prefixes::ReviewRows {
                    pin,
                    exemptions: &mut exemptions,
                    declarations: Some(&mut declarations),
                },
            )?;
            entries.push(comparisons);
        } else {
            suite_exemptions(
                tokenizer,
                input.catalog.preimages,
                suite,
                preparation,
                prefixes::ReviewRows {
                    pin,
                    exemptions: &mut exemptions,
                    declarations: Some(&mut declarations),
                },
            )?;
        }
    }
    if !exemptions.is_empty() {
        limits.rows(exemptions.len())?;
        exemptions.sort_unstable_by_key(|one| (one.pin, one.site));
        let mut digest = Digest::new(15);
        for one in &exemptions {
            limits.content(1, 2 * size_of::<Hash>() + 1 + size_of::<[u64; 4]>())?;
            limits.content(one.text.len(), 1)?;
            limits.content(one.reason.len(), 1)?;
            digest.raw(&one.pin);
            digest.tag(one.problem.kind as u8);
            digest.raw(&one.problem.id);
            for field in one.site.wire() {
                digest.raw(&field.to_le_bytes());
            }
            digest.bytes(one.text.as_bytes());
            digest.tokens(&one.ids, limits)?;
            digest.bytes(one.reason.as_bytes());
        }
        seal.exemptions = Some(Roster {
            count: exemptions.len(),
            digest: digest.finish(),
        });
    }
    manifest.lineage = Some(seal);
    Ok((
        InventoryReview {
            manifest,
            exemptions,
            declarations,
        },
        lineage,
        current,
    ))
}

fn link_roster(links: &[FamilyLink<Hash>], limits: &mut InventoryLimits) -> Result<Roster> {
    limits.rows(links.len())?;
    let mut ordered = limits.vec(links.len())?;
    ordered.extend(links.iter().map(|link| {
        let first = link.first.min(link.second);
        let second = link.first.max(link.second);
        (first, second, relationship_tag(link.relationship))
    }));
    ordered.sort_unstable();
    let mut digest = Digest::new(7);
    for (first, second, relationship) in ordered {
        digest.raw(&first);
        digest.raw(&second);
        digest.tag(relationship);
    }
    Ok(Roster {
        count: links.len(),
        digest: digest.finish(),
    })
}

/// A record resolved in the custodian domain, with a pinned reference supplied
/// independently from the caller's review input. The operator selection and
/// custodian clearance each bind the exact inventory revision.
pub(crate) struct ReviewRecord<'a> {
    pub(crate) principal: Hash,
    pub(crate) revision: Hash,
    pub(crate) record: &'a [u8],
}

pub(crate) struct IndependentReview<'a> {
    pub(crate) operator: ReviewRecord<'a>,
    pub(crate) custodian: ReviewRecord<'a>,
    pub(crate) exclusions: Roster,
    pub(crate) residual_relatedness: &'a [u8],
}

/// Trusted handoff from the operator environment. The expected exclusion
/// roster comes from the separately frozen excluded store. Principal IDs
/// are authenticated by the caller before entering this in-memory boundary.
pub(crate) struct ReviewAuthority<'a> {
    pub(crate) operator: Hash,
    pub(crate) custodian: Hash,
    pub(crate) operator_reference: Hash,
    pub(crate) custodian_reference: Hash,
    pub(crate) excluded_roster: Roster,
    pub(crate) contributors: &'a [Hash],
    /// Set from the custodian's approved inventory sequence.
    pub(crate) predecessor: Option<Hash>,
}

impl IndependentReview<'_> {
    pub(crate) fn references(&self, limits: &mut InventoryLimits) -> Result<(Hash, Hash)> {
        fn record(
            digest: &mut Digest,
            record: &ReviewRecord<'_>,
            limits: &mut InventoryLimits,
        ) -> Result<()> {
            limits.evidence(record.record)?;
            digest.raw(&record.principal);
            digest.raw(&record.revision);
            digest.bytes(record.record);
            Ok(())
        }

        let mut operator = Digest::new(8);
        record(&mut operator, &self.operator, limits)?;
        let mut custodian = Digest::new(9);
        record(&mut custodian, &self.custodian, limits)?;
        limits.evidence(self.residual_relatedness)?;
        custodian.roster(self.exclusions);
        custodian.bytes(self.residual_relatedness);
        Ok((operator.finish(), custodian.finish()))
    }

    fn verify(
        &self,
        frozen: &Manifest,
        authority: &ReviewAuthority<'_>,
        limits: &mut InventoryLimits,
    ) -> Result<()> {
        let revision = frozen.revision()?;
        if self.operator.revision != revision || self.custodian.revision != revision {
            return Err(Error::Invalid("inventory review revision differs"));
        }
        limits.rows(authority.contributors.len())?;
        if self.operator.principal != authority.operator
            || self.custodian.principal != authority.custodian
            || authority.operator == authority.custodian
            || [authority.operator, authority.custodian].contains(&[0; 32])
            || authority.contributors.iter().any(|principal| {
                *principal == authority.operator || *principal == authority.custodian
            })
        {
            return Err(Error::Invalid("inventory reviewers are not independent"));
        }
        if self.exclusions != authority.excluded_roster
            || frozen.roles[role_index(InventoryRole::Excluded)] != Some(self.exclusions)
        {
            return Err(Error::Invalid("inventory exclusion coverage differs"));
        }
        if self.references(limits)? != (authority.operator_reference, authority.custodian_reference)
        {
            return Err(Error::Invalid("inventory review references differ"));
        }
        Ok(())
    }
}

pub(crate) struct Approval<'a> {
    pub(crate) frozen: &'a Manifest,
    pub(crate) evidence: &'a IndependentReview<'a>,
    pub(crate) authority: &'a ReviewAuthority<'a>,
}

#[derive(Clone, Copy)]
pub(crate) struct InventoryBudget {
    pub(crate) reconciliation: InventoryLimits,
    pub(crate) catalog: ReviewBudget,
    /// Separate reservations when both scratch files have live contents.
    pub(crate) family_disk_bytes: u64,
    pub(crate) transcript_bytes: u64,
}

pub(crate) struct ReviewedInventory<'a> {
    catalog: ReviewedCatalog<'a>,
    transcript: File,
    history: Option<InventoryHistory>,
}

impl<'a> ReviewedInventory<'a> {
    pub(crate) fn catalog(&self) -> &ReviewedCatalog<'a> {
        &self.catalog
    }

    pub(crate) fn transcript(&mut self) -> io::Result<impl Read + '_> {
        self.transcript.rewind()?;
        Ok(&mut self.transcript)
    }

    pub(crate) fn history(&self) -> Option<&InventoryHistory> {
        self.history.as_ref()
    }

    pub(crate) fn into_history(self) -> Option<InventoryHistory> {
        self.history
    }
}

/// This is the entire contributor-facing result. Keep the underlying result
/// and its diagnostics, membership and transcript in the custodian domain.
pub(crate) fn contributor_verdict(
    result: &std::result::Result<ReviewedInventory<'_>, ReviewError>,
) -> bool {
    result.is_ok()
}

#[cfg(test)]
fn verify_standalone(
    input: &InventoryInput<'_>,
    approval: &Approval<'_>,
    limits: &mut InventoryLimits,
) -> Result<Vec<Hash>> {
    if approval.authority.predecessor.is_some() {
        return Err(Error::Invalid("standalone inventory has a predecessor"));
    }
    approval
        .evidence
        .verify(approval.frozen, approval.authority, limits)?;
    let (observed, pins) = manifest_and_pins(input, limits, |pin, _| pin, |pin| *pin)?;
    approval.frozen.reconcile(&observed)?;
    Ok(pins)
}

/// Rehearse the standalone catalog boundary on a frozen input.
#[cfg(test)]
pub(crate) fn replay_inventory<'a>(
    input: InventoryInput<'a>,
    approval: Approval<'_>,
    tokenizer: &'a Tokenizer,
    mut budget: InventoryBudget,
    private_parent: &Path,
) -> std::result::Result<ReviewedInventory<'a>, ReviewError> {
    verify_standalone(&input, &approval, &mut budget.reconciliation)?;
    finish_inventory(input, tokenizer, budget, private_parent, None)
}

fn verify_lineage_approval(
    lineage: &Lineage<'_, '_>,
    approval: &Approval<'_>,
    limits: &mut InventoryLimits,
) -> Result<()> {
    approval
        .evidence
        .verify(approval.frozen, approval.authority, limits)?;
    if lineage.predecessor.revision() != approval.authority.predecessor {
        return Err(Error::Invalid("inventory predecessor revision differs"));
    }
    Ok(())
}

pub(crate) fn review_inventory<'a>(
    input: InventoryInput<'a>,
    lineage: &Lineage<'a, '_>,
    approval: Approval<'_>,
    tokenizer: &'a Tokenizer,
    mut budget: InventoryBudget,
    private_parent: &Path,
) -> std::result::Result<ReviewedInventory<'a>, ReviewError> {
    let limits = &mut budget.reconciliation;
    verify_lineage_approval(lineage, &approval, limits)?;
    let mut entries = Vec::new();
    let (review, mut lineage, current) = prepare_review(
        &input,
        lineage,
        tokenizer,
        limits,
        &mut budget.catalog.preparation,
        Some(&mut entries),
    )?;
    approval.frozen.reconcile(&review.manifest)?;
    drop(review);
    lineage.verify_members(input.catalog.catalog, limits)?;
    let history = lineage.history(&current, approval.frozen.revision()?, limits)?;
    let mut archived = limits.vec(lineage.archived.len())?;
    for &(pin, suite) in &lineage.archived {
        if current.binary_search_by_key(&pin, |one| one.0).is_err() {
            archived.push(suite);
        }
    }
    let sources = || {
        history
            .sources
            .iter()
            .filter_map(|(member, role)| (*role == SourceRole::SourceOnly).then_some(*member))
    };
    let mut source_only = limits.vec(sources().count())?;
    source_only.extend(sources());
    let replay = SuiteHistory {
        archived: &archived,
        entries,
        source_only: &source_only,
    };
    finish_inventory(
        input,
        tokenizer,
        budget,
        private_parent,
        Some((history, replay)),
    )
}

fn finish_inventory<'a>(
    input: InventoryInput<'a>,
    tokenizer: &'a Tokenizer,
    budget: InventoryBudget,
    private_parent: &Path,
    history: Option<(InventoryHistory, SuiteHistory<'a, '_>)>,
) -> std::result::Result<ReviewedInventory<'a>, ReviewError> {
    #[cfg(unix)]
    let mut disk = ScratchDisk::new(budget.family_disk_bytes);
    #[cfg(windows)]
    let mut disk = ScratchDisk::in_directory(budget.family_disk_bytes, private_parent)
        .map_err(ReviewError::Incomplete)?;
    let (mut index, transcript) =
        private_scratch(private_parent).map_err(ReviewError::Incomplete)?;
    let mut transcript = Transcript::new(transcript, budget.transcript_bytes);
    let record_join = |first: &Hash, second: &Hash, reason| transcript.join(first, second, reason);
    let (catalog, history) = if let Some((approved, replay)) = history {
        (
            review_catalog_with_history(
                input.catalog,
                Some(replay),
                tokenizer,
                budget.catalog,
                &mut index,
                &mut disk,
                record_join,
            )?,
            Some(approved),
        )
    } else {
        (
            review_catalog(
                input.catalog,
                tokenizer,
                budget.catalog,
                &mut index,
                &mut disk,
                record_join,
            )?,
            None,
        )
    };
    let transcript = transcript.finish().map_err(ReviewError::Incomplete)?;
    Ok(ReviewedInventory {
        catalog,
        transcript,
        history,
    })
}

#[cfg(unix)]
fn private_scratch(parent: &Path) -> io::Result<(File, File)> {
    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    let path = parent.join(format!("inventory-{:032x}", u128::from_le_bytes(random)));
    fs::DirBuilder::new().mode(0o700).create(&path)?;
    let directory = Directory(path);
    let open = |name| {
        let path = directory.0.join(name);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        fs::remove_file(path)?;
        Ok::<_, io::Error>(file)
    };
    Ok((open("index")?, open("joins")?))
}

#[cfg(windows)]
fn private_scratch(parent: &Path) -> io::Result<(File, File)> {
    use nacre_host::windows::files::{Directory, stamp};

    // std passes these Win32 access rights and flags through to CreateFileW.
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const DELETE: u32 = 0x0001_0000;
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    let directory = Directory::open_private(parent)?;
    nacre_host::windows::security::own_new_objects()?;

    directory.with_native_path(|path| {
        let open = || loop {
            let mut random = [0; 16];
            getrandom::fill(&mut random).map_err(io::Error::other)?;
            let name = format!("inventory-{:032x}", u128::from_le_bytes(random));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
                .share_mode(0)
                .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path.join(name))
            {
                Ok(file) => {
                    // A delete-on-close file can be delete-pending on open.
                    let evidence = stamp(file.as_handle())?;
                    if evidence.links != 1
                        || evidence.directory
                        || evidence.identity.volume_serial != directory.identity().volume_serial
                    {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    return Ok(file);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        };
        Ok((open()?, open()?))
    })
}

pub(super) const JOIN_BYTES: usize = 2 * size_of::<Hash>() + 2;

pub(super) struct Transcript<W> {
    writer: W,
    bytes: u64,
    limit: u64,
}

impl<W: Write> Transcript<W> {
    pub(super) fn new(writer: W, limit: u64) -> Self {
        Self {
            writer,
            bytes: 0,
            limit,
        }
    }

    pub(super) fn join(
        &mut self,
        first: &Hash,
        second: &Hash,
        reason: JoinReason,
    ) -> io::Result<()> {
        let end = transcript_end(self.bytes, JOIN_BYTES as u64, self.limit)?;
        let mut entry = [0; JOIN_BYTES];
        entry[..32].copy_from_slice(first);
        entry[32..64].copy_from_slice(second);
        entry[64..].copy_from_slice(&match reason {
            JoinReason::Custodian(relationship) => [0, relationship_tag(relationship)],
            JoinReason::ContainedCall => [2, 0],
            JoinReason::Shingles(reason) => [
                1,
                u8::from(reason.jaccard) | (u8::from(reason.containment) << 1),
            ],
        });
        self.writer.write_all(&entry)?;
        self.bytes = end;
        Ok(())
    }

    pub(super) fn finish(mut self) -> io::Result<W> {
        self.writer.flush()?;
        Ok(self.writer)
    }
}

pub(super) fn transcript_end(offset: u64, bytes: u64, limit: u64) -> io::Result<u64> {
    offset
        .checked_add(bytes)
        .filter(|&end| end <= limit && end <= i64::MAX as u64)
        .ok_or_else(|| io::Error::other("inventory transcript bytes"))
}
