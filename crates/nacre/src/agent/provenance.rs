mod inventory;
mod legacy;
mod pages;

pub(super) use legacy::LegacyInventory;

#[cfg(test)]
use pages::read as read_inventory;
pub(super) use pages::{HistoryRoot, pack_history};

use std::{
    cell::OnceCell,
    collections::{BTreeMap, BTreeSet},
    io::{ErrorKind, Read, Write},
};

use nacre_codec::{BoundedString, Encode, Hash};
use serde::{Deserialize, Serialize};

use crate::local::codec::JsonSize;

use super::{
    Error, Result, blob_id, decode, digest,
    models::{ModelRole, Models},
    policy::{Chat, Role},
    scheduler::State,
};

#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
#[serde(deny_unknown_fields)]
pub(super) struct Inventory<H> {
    pub version: u16,
    #[serde(rename = "scripts")]
    _scripts: BTreeMap<String, String>,
    reviews: BTreeMap<String, Review>,
    history: H,
}

pub(super) fn script_builder(config: &super::Root, name: &str, run: &str) -> Result<String> {
    let file = super::private::open(config, name).map_err(|_| Error::Provenance)?;
    let (version, builder) = inventory::read(file, inventory::Script(run))?;
    if !matches!(version, 1..=3) {
        return Err(Error::Provenance);
    }
    builder.ok_or(Error::Provenance)
}

pub(super) fn read_paged(
    file: impl Read,
    reviews: &BTreeSet<&str>,
) -> Result<Inventory<HistoryRoot>> {
    inventory::read(
        file,
        inventory::Publication {
            reviews,
            history: inventory::Typed(std::marker::PhantomData),
        },
    )
}

#[cfg(test)]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HistoryIndex {
    catalog_revision: Hash,
    opening_checkpoint: Hash,
    active: Vec<History>,
    retired: Vec<History>,
    proposed: Vec<History>,
    openings: Vec<History>,
    audit: Vec<History>,
    reserved: Vec<History>,
    excluded: Vec<History>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HistoryCheckpoint {
    version: u16,
    catalog_revision: Hash,
    opening_checkpoint: Hash,
    counts: Coverage,
    index_digest: Hash,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Coverage {
    active: u64,
    retired: u64,
    proposed: u64,
    openings: u64,
    audit: u64,
    reserved: u64,
    excluded: u64,
}

pub(super) struct VerifiedInventory<'a> {
    reviews: &'a BTreeMap<String, Review>,
    catalog_revision: Hash,
    opening_checkpoint: Hash,
    history: pages::Rows<'a>,
}

#[cfg(test)]
impl HistoryIndex {
    fn coverage(&self) -> Coverage {
        Coverage {
            active: self.active.len() as u64,
            retired: self.retired.len() as u64,
            proposed: self.proposed.len() as u64,
            openings: self.openings.len() as u64,
            audit: self.audit.len() as u64,
            reserved: self.reserved.len() as u64,
            excluded: self.excluded.len() as u64,
        }
    }

    fn digest(&self) -> Result<Hash> {
        serde_json::to_vec(self)
            .map(|bytes| digest(&bytes))
            .map_err(|_| Error::Provenance)
    }

    fn comparable(&self) -> impl Iterator<Item = &History> {
        self.active
            .iter()
            .chain(&self.retired)
            .chain(&self.proposed)
            .chain(&self.openings)
    }

    fn held_out(&self) -> impl Iterator<Item = &History> {
        self.audit
            .iter()
            .chain(&self.reserved)
            .chain(&self.excluded)
    }
}

#[cfg(test)]
impl Inventory<HistoryIndex> {
    pub(super) fn verify(
        &self,
        expected: &HistoryCheckpoint,
        encode: &impl Fn(&str) -> Result<Vec<u32>>,
    ) -> Result<VerifiedInventory<'_>> {
        let index = &self.history;
        if self.version != 2
            || expected.version != 1
            || index.catalog_revision == [0; 32]
            || index.catalog_revision != expected.catalog_revision
            || index.opening_checkpoint == [0; 32]
            || index.opening_checkpoint != expected.opening_checkpoint
            || index.coverage() != expected.counts
            || index.digest()? != expected.index_digest
        {
            return Err(Error::Provenance);
        }
        for row in index.comparable().chain(index.held_out()) {
            row.original.verify(encode)?;
            row.rendered.verify(encode)?;
        }
        Ok(VerifiedInventory {
            reviews: &self.reviews,
            catalog_revision: index.catalog_revision,
            opening_checkpoint: index.opening_checkpoint,
            history: pages::Rows::Memory(index),
        })
    }
}

#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
#[serde(deny_unknown_fields)]
struct Review {
    fingerprint: Hash,
    rights_evidence: String,
    family_evidence: String,
    audit_evidence: String,
    origin_evidence: String,
    origin: Origin,
}

#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Origin {
    PublicHuman,
    Teacher {
        run: String,
        input_hashes: Vec<Hash>,
        #[serde(default)]
        inputs: Vec<String>,
    },
    Excluded,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct History {
    original: Material,
    rendered: Material,
    family: Hash,
    links: Vec<Hash>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Candidate {
    review: String,
    kind: u8,
    family: Hash,
    sources: Vec<Source>,
    rendered: Material,
    branches: Vec<Material>,
    links: Vec<Hash>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Source {
    corpus: String,
    uri: String,
    revision: String,
    license: String,
    license_uri: String,
    attribution: String,
    notices: String,
    changes: String,
    transform: String,
    original: Material,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Material {
    text: String,
    tokens: Vec<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Destination {
    Pool,
    Post,
}

#[derive(Serialize)]
pub(super) struct Report {
    catalog_revision: Hash,
    opening_checkpoint: Hash,
    fingerprint: Hash,
    original_ids: Vec<Hash>,
    rendered_id: Hash,
    family: Hash,
    rights_evidence: Hash,
    family_evidence: Hash,
    audit_evidence: Hash,
    origin_evidence: Hash,
    teacher: Option<Teacher>,
}

#[derive(Serialize)]
struct Teacher {
    model: String,
    request_hashes: Vec<Hash>,
    input_hashes: Vec<Hash>,
    inputs: Vec<String>,
}

struct Record<'a> {
    ids: [Hash; 2],
    tokens: &'a [u32],
    shingles: OnceCell<BTreeSet<&'a [u32]>>,
}

impl Record<'_> {
    fn new(ids: [Hash; 2], tokens: &[u32]) -> Record<'_> {
        Record {
            ids,
            tokens,
            shingles: OnceCell::new(),
        }
    }

    fn shingles(&self) -> &BTreeSet<&[u32]> {
        self.shingles.get_or_init(|| {
            if self.tokens.is_empty() {
                BTreeSet::new()
            } else {
                self.tokens.windows(self.tokens.len().min(13)).collect()
            }
        })
    }

    fn exact(&self, other: &Record<'_>) -> bool {
        self.ids.iter().any(|id| other.ids.contains(id))
            || (!self.tokens.is_empty() && self.tokens == other.tokens)
    }

    fn similar(&self, other: &Record<'_>) -> bool {
        if self.tokens.is_empty() || other.tokens.is_empty() {
            return false;
        }
        let shared = self.shingles().intersection(other.shingles()).count() as u128;
        let left = self.shingles().len() as u128;
        let right = other.shingles().len() as u128;
        5 * shared >= 4 * (left + right - shared) || 10 * shared >= 9 * left.min(right)
    }
}

impl Material {
    fn verify(&self, encode: &impl Fn(&str) -> Result<Vec<u32>>) -> Result<()> {
        if self.text.is_empty()
            || self.tokens.is_empty()
            || self.tokens.iter().any(|&id| id >= nacre_text::VOCAB_SIZE)
            || encode(&self.text)? != self.tokens
        {
            return Err(Error::Provenance);
        }
        Ok(())
    }

    fn original_id(&self) -> Hash {
        blob_id(self.text.as_bytes())
    }

    fn record(&self) -> Record<'_> {
        let bytes = self.text.as_bytes();
        Record::new([blob_id(bytes), normalized_id(bytes)], &self.tokens)
    }
}

impl History {
    fn records(&self) -> [Record<'_>; 2] {
        [self.original.record(), self.rendered.record()]
    }
}

impl Source {
    fn metadata(&self) -> [&str; 9] {
        [
            &self.corpus,
            &self.uri,
            &self.revision,
            &self.license,
            &self.license_uri,
            &self.attribution,
            &self.notices,
            &self.changes,
            &self.transform,
        ]
    }

    fn verify(&self, kind: u8, destination: Destination) -> Result<()> {
        if self.metadata().iter().any(|value| value.trim().is_empty())
            || !public_uri(&self.uri)
            || !public_uri(&self.license_uri)
        {
            return Err(Error::Provenance);
        }
        let source = nacre_exam::Source {
            corpus: source_field(&self.corpus)?,
            uri: source_field(&self.uri)?,
            revision: source_field(&self.revision)?,
            license: source_field(&self.license)?,
            license_uri: source_field(&self.license_uri)?,
            notices: blob_id(self.notices.as_bytes()),
            provenance: [0; 32], // The provenance Blob ID is a fixed-width field.
            original: self.original.original_id(),
            transform: source_field(&self.transform)?,
        };
        let limit = if destination == Destination::Post {
            4096
        } else {
            16384
        };
        if source.encode_to_vec().len() > limit {
            return Err(Error::Provenance);
        }
        let permissive = matches!(
            self.license.as_str(),
            "MIT" | "BSD-2-Clause" | "BSD-3-Clause" | "Apache-2.0"
        );
        let open = matches!(
            self.license.as_str(),
            "Public-Domain" | "CC0-1.0" | "CC-BY-4.0" | "CC-BY-SA-4.0" | "ODC-By-1.0"
        );
        if !(open || permissive && (kind == 1 || destination == Destination::Pool)) {
            return Err(Error::Provenance);
        }
        Ok(())
    }
}

fn source_field<const N: usize>(value: &str) -> Result<BoundedString<N>> {
    BoundedString::new(value.to_owned()).map_err(|_| Error::Provenance)
}

pub(super) fn fixture_match(text: &str, fixtures: &BTreeSet<Hash>) -> bool {
    let bytes = text.as_bytes();
    fixtures.contains(&blob_id(bytes)) || fixtures.contains(&normalized_id(bytes))
}

fn public_uri(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !authority.is_empty()
        && !authority.contains('@')
        && !value
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
}

#[cfg(test)]
fn check(
    inventory: VerifiedInventory<'_>,
    candidates: &[Candidate],
    destination: Destination,
    fixture_ids: &BTreeSet<Hash>,
    models: Option<&Models>,
    state: &mut State,
    encode: impl Fn(&str) -> Result<Vec<u32>>,
) -> Result<Vec<Report>> {
    prepare(inventory, candidates, destination, fixture_ids, encode)?.reports(
        fixture_ids,
        models,
        state,
    )
}

pub(super) struct Publication<'a> {
    catalog_revision: Hash,
    opening_checkpoint: Hash,
    staged: Vec<Staged<'a>>,
    families: Vec<Result<Hash>>,
}

pub(super) fn prepare<'a>(
    inventory: VerifiedInventory<'a>,
    candidates: &'a [Candidate],
    destination: Destination,
    fixture_ids: &BTreeSet<Hash>,
    encode: impl Fn(&str) -> Result<Vec<u32>>,
) -> Result<Publication<'a>> {
    if candidates.is_empty() || destination == Destination::Post && candidates.len() != 1 {
        return Err(Error::Provenance);
    }
    let mut staged: Vec<Staged<'_>> = Vec::new();
    for candidate in candidates {
        candidate.verify_shape(destination)?;
        let review = inventory
            .reviews
            .get(&candidate.review)
            .ok_or(Error::Provenance)?;
        let evidence = [
            &review.rights_evidence,
            &review.family_evidence,
            &review.audit_evidence,
            &review.origin_evidence,
        ];
        if evidence.iter().any(|record| record.trim().is_empty())
            || review.fingerprint != fingerprint(candidate)?
        {
            return Err(Error::Provenance);
        }
        let mut originals = Vec::new();
        let mut sources = BTreeSet::new();
        for source in &candidate.sources {
            source.verify(candidate.kind, destination)?;
            if !sources.insert((&source.corpus, &source.uri, &source.revision)) {
                return Err(Error::Provenance);
            }
            if source
                .metadata()
                .iter()
                .any(|text| fixture_match(text, fixture_ids))
            {
                return Err(Error::Contamination);
            }
            originals.push(source.original.original_id());
        }

        let mut records = Vec::new();
        for part in candidate.parts() {
            part.verify(&encode)?;
            let record = part.record();
            if record.ids.iter().any(|id| fixture_ids.contains(id))
                || staged
                    .iter()
                    .flat_map(|other| &other.records)
                    .any(|other| record.exact(other))
            {
                return Err(Error::Contamination);
            }
            records.push(record);
        }
        staged.push(Staged {
            candidate,
            review,
            originals,
            records,
        });
    }

    let mut families = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in &staged {
        let result = family(entry, &staged, &inventory.history, destination).and_then(|id| {
            if entry.candidate.family != id || !seen.insert(id) {
                return Err(Error::Novelty);
            }
            Ok(id)
        });
        let done = result.is_err();
        families.push(result);
        if done {
            break;
        }
    }
    Ok(Publication {
        catalog_revision: inventory.catalog_revision,
        opening_checkpoint: inventory.opening_checkpoint,
        staged,
        families,
    })
}

impl Publication<'_> {
    pub(super) fn reports(
        self,
        fixture_ids: &BTreeSet<Hash>,
        models: Option<&Models>,
        state: &mut State,
    ) -> Result<Vec<Report>> {
        let mut reports = Vec::new();
        let mut size = JsonSize::default();
        size.write_all(b"[]\n").map_err(|_| Error::OutputTooLarge)?;
        for (entry, family) in self.staged.iter().zip(self.families) {
            let Staged {
                candidate,
                review,
                originals,
                ..
            } = entry;
            let family = family?;
            let teacher = match &review.origin {
                Origin::PublicHuman => None,
                Origin::Teacher {
                    run,
                    input_hashes,
                    inputs,
                } => {
                    let mut hashes = input_hashes.iter();
                    let mut remaining: BTreeSet<_> = originals.iter().copied().collect();
                    let mut request_hashes = Vec::new();
                    let model = state.verified_run(
                        run,
                        Role::Teacher,
                        Some(input_hashes.len()),
                        |receipt| {
                            if hashes.next() != Some(&receipt.input) {
                                return Err(Error::Provenance);
                            }
                            if let Some(output) = receipt.output {
                                remaining.remove(&output);
                            }
                            request_hashes.push(digest(receipt.id.as_bytes()));
                            Ok(())
                        },
                    )?;
                    // The teacher model must still be in the person's list.
                    if !models
                        .and_then(|models| models.model(&model))
                        .is_some_and(|model| model.has(ModelRole::Teacher))
                    {
                        return Err(Error::Policy);
                    }
                    if !remaining.is_empty() {
                        return Err(Error::Provenance);
                    }
                    if inputs.len() != input_hashes.len() {
                        return Err(Error::Provenance);
                    }
                    for (input, hash) in inputs.iter().zip(input_hashes) {
                        let chat: Chat = decode(input.as_bytes()).map_err(|_| Error::Provenance)?;
                        if digest(input.as_bytes()) != *hash || chat.model != model {
                            return Err(Error::Provenance);
                        }
                        if fixture_match(input, fixture_ids)
                            || chat
                                .message_contents()
                                .any(|text| fixture_match(text, fixture_ids))
                        {
                            return Err(Error::Contamination);
                        }
                    }
                    Some(Teacher {
                        model,
                        request_hashes,
                        input_hashes: input_hashes.clone(),
                        inputs: inputs.clone(),
                    })
                }
                Origin::Excluded => return Err(Error::Contamination),
            };
            let report = Report {
                catalog_revision: self.catalog_revision,
                opening_checkpoint: self.opening_checkpoint,
                fingerprint: review.fingerprint,
                original_ids: originals.clone(),
                rendered_id: candidate.rendered.original_id(),
                family,
                rights_evidence: digest(review.rights_evidence.as_bytes()),
                family_evidence: digest(review.family_evidence.as_bytes()),
                audit_evidence: digest(review.audit_evidence.as_bytes()),
                origin_evidence: digest(review.origin_evidence.as_bytes()),
                teacher,
            };
            if !reports.is_empty() {
                size.write_all(b",").map_err(|_| Error::OutputTooLarge)?;
            }
            serde_json::to_writer(&mut size, &report).map_err(|error| {
                if error.io_error_kind() == Some(ErrorKind::FileTooLarge) {
                    Error::OutputTooLarge
                } else {
                    Error::Storage
                }
            })?;
            reports.push(report);
        }
        Ok(reports)
    }
}

impl Candidate {
    pub(super) fn review_id(&self) -> &str {
        &self.review
    }

    fn verify_shape(&self, destination: Destination) -> Result<()> {
        if self.kind > 24
            || !(1..=4096).contains(&self.sources.len())
            || self.kind >= 7 && self.branches.is_empty()
        {
            return Err(Error::Provenance);
        }
        if destination == Destination::Post {
            let [source] = self.sources.as_slice() else {
                return Err(Error::Provenance);
            };
            let minimum = if self.kind == 6 { 2048 } else { 160 };
            if self.kind > 6
                || !self.branches.is_empty()
                || !(minimum..=4096).contains(&self.rendered.tokens.len())
                || source.original.text.len() > 8192
                || source.notices.len() > 4096
                || source.transform != "verbatim"
                || source.original.text != self.rendered.text
            {
                return Err(Error::Provenance);
            }
        }
        Ok(())
    }

    fn parts(&self) -> impl Iterator<Item = &Material> {
        self.sources
            .iter()
            .map(|source| &source.original)
            .chain(std::iter::once(&self.rendered))
            .chain(&self.branches)
    }
}

struct Staged<'a> {
    candidate: &'a Candidate,
    review: &'a Review,
    originals: Vec<Hash>,
    records: Vec<Record<'a>>,
}

fn history_links(row: &History) -> impl Iterator<Item = Hash> + '_ {
    [row.original.original_id(), row.family]
        .into_iter()
        .chain(row.links.iter().copied())
}

struct ComparisonKeys {
    exact: BTreeSet<Hash>,
    shingles: Vec<Vec<Hash>>,
}

fn comparison_keys<'a, 'b: 'a>(
    records: impl IntoIterator<Item = &'a Record<'b>>,
    links: impl Iterator<Item = Hash>,
) -> ComparisonKeys {
    let mut exact: BTreeSet<_> = links.collect();
    let mut shingles = Vec::new();
    for record in records {
        exact.extend(record.ids);
        shingles.push(
            record
                .shingles()
                .iter()
                .map(|shingle| {
                    let mut hash = blake3::Hasher::new();
                    for token in *shingle {
                        hash.update(&token.to_le_bytes());
                    }
                    *hash.finalize().as_bytes()
                })
                .collect(),
        );
    }
    ComparisonKeys { exact, shingles }
}

fn history_keys(row: &History) -> ComparisonKeys {
    comparison_keys(&row.records(), history_links(row))
}

fn history_overlap(row: &History, records: &[Record<'_>], links: impl Fn(Hash) -> bool) -> bool {
    history_links(row).any(links)
        || row.records().iter().any(|prior| {
            records
                .iter()
                .any(|part| part.exact(prior) || part.similar(prior))
        })
}

fn connected(
    row: &History,
    linked: &BTreeSet<Hash>,
    component: &[&Record<'_>],
    historical: &mut pages::Reached<'_>,
) -> Result<bool> {
    let original = row.original.original_id();
    if [original, row.family]
        .iter()
        .chain(&row.links)
        .any(|id| linked.contains(id))
    {
        return Ok(true);
    }
    let records = row.records();
    if records.iter().any(|prior| {
        component
            .iter()
            .any(|part| part.exact(prior) || part.similar(prior))
    }) {
        return Ok(true);
    }
    historical.any(
        || {
            comparison_keys(
                &records,
                [original, row.family]
                    .into_iter()
                    .chain(row.links.iter().copied()),
            )
        },
        |prior| {
            history_overlap(prior, &records, |id| {
                id == original || id == row.family || row.links.contains(&id)
            })
        },
    )
}

fn family<'a>(
    entry: &Staged<'a>,
    staged: &[Staged<'a>],
    history: &pages::Rows<'_>,
    destination: Destination,
) -> Result<Hash> {
    let Staged {
        candidate,
        originals,
        records,
        ..
    } = entry;
    let mut linked: BTreeSet<_> = candidate.links.iter().chain(originals).copied().collect();
    let mut family = *originals.iter().min().ok_or(Error::Provenance)?;
    let mut unresolved: BTreeSet<_> = candidate
        .links
        .iter()
        .copied()
        .filter(|id| {
            !staged
                .iter()
                .any(|other| !std::ptr::eq(entry, other) && other.originals.contains(id))
        })
        .collect();
    history.visit(false, |_, row| {
        unresolved.remove(&row.family);
        unresolved.remove(&row.original.original_id());
        if row
            .records()
            .iter()
            .any(|prior| records.iter().any(|part| part.exact(prior)))
        {
            return Err(Error::Novelty);
        }
        Ok(())
    })?;

    let mut component: Vec<_> = records.iter().collect();
    let mut reached = BTreeSet::new();
    let mut historical = history.reached();
    // Close over staged and historic rows. The reached historical rows and
    // membership marks stay on disk even when the component spans the catalog.
    loop {
        let mut changed = false;
        for (index, other) in staged.iter().enumerate() {
            if std::ptr::eq(entry, other) || reached.contains(&index) {
                continue;
            }
            let ids = other.originals.iter().chain(&other.candidate.links);
            if ids.clone().any(|id| linked.contains(id))
                || component
                    .iter()
                    .any(|part| other.records.iter().any(|prior| part.similar(prior)))
                || historical.any(
                    || comparison_keys(&other.records, ids.clone().copied()),
                    |row| {
                        history_links(row).any(|id| ids.clone().any(|other| *other == id))
                            || row
                                .records()
                                .iter()
                                .any(|prior| other.records.iter().any(|part| part.similar(prior)))
                    },
                )?
            {
                reached.insert(index);
                linked.extend(&other.originals);
                linked.extend(&other.candidate.links);
                component.extend(&other.records);
                family = family.min(*other.originals.iter().min().ok_or(Error::Provenance)?);
                changed = true;
            }
        }
        history.visit(false, |index, row| {
            if historical.contains(index)? || !connected(row, &linked, &component, &mut historical)?
            {
                return Ok(());
            }
            if destination == Destination::Post {
                return Err(Error::Novelty);
            }
            historical.insert(index, row)?;
            family = family.min(row.family).min(row.original.original_id());
            changed = true;
            Ok(())
        })?;
        if !changed {
            break;
        }
    }
    history.visit(true, |_, row| {
        if connected(row, &linked, &component, &mut historical)? {
            return Err(Error::Contamination);
        }
        Ok(())
    })?;
    if !unresolved.is_empty() {
        return Err(Error::Provenance);
    }
    Ok(family)
}

pub(super) fn fingerprint(candidate: &Candidate) -> Result<Hash> {
    serde_json::to_vec(candidate)
        .map(|canonical| digest(&canonical))
        .map_err(|_| Error::Provenance)
}

pub(super) fn normalized_id(bytes: &[u8]) -> Hash {
    let mut copy = Vec::new();
    Normalization::default().append(bytes, &mut copy);
    blob_id(&copy)
}

#[derive(Default)]
pub(super) struct Normalization {
    started: bool,
    separator: bool,
}

impl Normalization {
    pub(super) fn append(&mut self, bytes: &[u8], output: &mut Vec<u8>) {
        for &byte in bytes {
            if matches!(byte, 9..=13 | 32) {
                self.separator = self.started;
            } else {
                if self.separator {
                    output.push(b' ');
                    self.separator = false;
                }
                output.push(byte);
                self.started = true;
            }
        }
    }
}

impl Candidate {
    #[cfg_attr(not(unix), allow(dead_code, reason = "Exam posting is a Unix host."))]
    pub(super) fn post(
        &self,
        report: &serde_json::Value,
        base: Hash,
        deposit: u128,
        salt: Hash,
    ) -> Result<Vec<u8>> {
        use nacre_codec::{BoundedBytes, List, Versioned};

        self.verify_shape(Destination::Post)?;
        let [source] = self.sources.as_slice() else {
            return Err(Error::Provenance);
        };
        let mut audit = report.as_object().ok_or(Error::Provenance)?.clone();
        audit.remove("catalog_revision");
        audit.remove("opening_checkpoint");
        let report_text = serde_json::to_string(&serde_json::json!({
            "attribution": source.attribution,
            "changes": source.changes,
            "audit": audit,
        }))
        .map_err(|_| Error::Provenance)?;
        let mut provenance = 1u16.encode_to_vec();
        u8::from(!report["teacher"].is_null()).encode(&mut provenance);
        source_field::<4091>(&report_text)?.encode(&mut provenance);
        let original = source.original.text.as_bytes();
        let notices = source.notices.as_bytes();
        let source = nacre_exam::Source {
            corpus: source_field(&source.corpus)?,
            uri: source_field(&source.uri)?,
            revision: source_field(&source.revision)?,
            license: source_field(&source.license)?,
            license_uri: source_field(&source.license_uri)?,
            notices: blob_id(notices),
            provenance: blob_id(&provenance),
            original: blob_id(original),
            transform: source_field(&source.transform)?,
        };
        let mut post = salt.encode_to_vec();
        base.encode(&mut post);
        self.kind.encode(&mut post);
        source.encode(&mut post);
        Versioned::<_, 1>(
            BoundedBytes::<8192>::new(original.to_vec()).map_err(|_| Error::Provenance)?,
        )
        .encode(&mut post);
        Versioned::<_, 1>(
            BoundedBytes::<4096>::new(notices.to_vec()).map_err(|_| Error::Provenance)?,
        )
        .encode(&mut post);
        Versioned::<_, 1>(BoundedBytes::<4096>::new(provenance).map_err(|_| Error::Provenance)?)
            .encode(&mut post);
        List::<_, 4096>::new(self.rendered.tokens.clone())
            .map_err(|_| Error::Provenance)?
            .encode(&mut post);
        deposit.encode(&mut post);
        Ok(post)
    }
}

#[cfg(test)]
mod tests;
#[cfg(all(test, unix))]
pub(in crate::local) use tests::exam_candidates;
