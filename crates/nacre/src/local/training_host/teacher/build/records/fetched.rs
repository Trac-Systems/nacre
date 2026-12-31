//! Reproduce indexed input streams from locally pinned fetch objects.

use crate::local::Verification as Verify;
use crate::local::roots::Root;

use super::super::super::{Source, check_source_policy_for_size, source_entry, valid_source_id};
use super::fetched_hash::{sha1, split_key};
use super::{
    BTreeMap, BTreeSet, Code, Digest, Exclusion, Hash, Heldout, Inventory, Kind, Review, Sha256,
    Value, json, live, valid_ids,
};
use super::{
    checked::{BLOCK, Checked, io_code},
    fetch_pin::{Codec, Format, Pin, PinRow, path_name},
    strict_json::validate_unique_json,
    verified::{FilePin, Replay, Resources, parquet},
};
use serde::{Deserialize, Serialize};
use std::io::{BufReader, Read};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Split {
    fraction: String,
    pub(super) tokens: u64,
    pub(super) max_records: Option<u64>,
}

impl Split {
    pub(super) fn fraction(&self) -> Result<&[u8], Code> {
        let digits = self
            .fraction
            .strip_prefix("0.")
            .ok_or_else(|| Verify::SplitPrefix.refuse())?
            .as_bytes();
        if digits.iter().all(u8::is_ascii_digit)
            && digits.iter().any(|digit| *digit != b'0')
            && self.tokens > 0
            && self.max_records != Some(0)
        {
            Ok(digits)
        } else {
            Err(Verify::SplitBounds.refuse())
        }
    }
}

pub(super) fn selected(fraction: &[u8], source: &str, name: &str) -> bool {
    let mut numerator = u128::from(split_key(source, name));
    for &digit in fraction {
        numerator *= 10;
        match ((numerator >> 64) as u8 + b'0').cmp(&digit) {
            std::cmp::Ordering::Less => return true,
            std::cmp::Ordering::Greater => return false,
            std::cmp::Ordering::Equal => numerator &= u128::from(u64::MAX),
        }
    }
    false
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HeldSource {
    id: String,
    fetched: Hash,
    retained: Vec<usize>,
}

pub(in super::super) struct Manifest {
    approval: Approval,
    input: Input,
}

enum Input {
    Legacy {
        files: Vec<File>,
        git: Option<GitProof>,
    },
    Verified {
        files: Vec<FilePin>,
        fetched_sha256: Hash,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Legacy {
    version: u8,
    approval: Approval,
    files: Vec<File>,
    git: Option<GitProof>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verified {
    version: u8,
    approval: Value,
    fetched_sha256: Hash,
    files: Vec<FilePin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    version: u8,
    approval: Value,
    files: Vec<PinRow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GitProof {
    commit: Hash,
    trees: Vec<Tree>,
    extensions: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tree {
    id: String,
    digest: Hash,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    id: String,
    origin: String,
    url: String,
    revision: String,
    license: String,
    license_evidence_url: String,
    size_bytes: Option<u64>,
    status: String,
    decided_by: String,
    decided_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    path: String,
    digest: Hash,
    bytes: u64,
    sha256: Hash,
}

pub(super) fn check_generation(directory: &Root, review: &Review) -> Result<(), Code> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Generation {
        version: u8,
        network: u32,
        fork: u32,
        heldout: Hash,
    }

    let raw = super::super::private::read(directory, "fetched-generation.json", 4096)
        .map_err(super::super::storage)?;
    let generation: Generation = json(&raw, Verify::EvidenceJson)?;
    if generation.version != 1
        || (generation.network, generation.fork) != (review.network, review.fork)
        || generation.heldout != review.heldout
    {
        return Err(Code::StaleReference);
    }
    Ok(())
}

impl Manifest {
    fn read(inventory: &mut Inventory<'_>, digest: Hash, id: &str) -> Result<Self, Code> {
        #[derive(Deserialize)]
        struct Version {
            version: u8,
        }

        let raw = inventory.read(Kind::Fetched, digest)?;
        let manifest = match json::<Version>(&raw, Verify::EvidenceJson)?.version {
            1 => {
                let Legacy {
                    version: 1,
                    approval,
                    files,
                    git,
                } = json(&raw, Verify::EvidenceJson)?
                else {
                    return Err(Verify::LegacyVersion.refuse());
                };
                Self {
                    approval,
                    input: Input::Legacy { files, git },
                }
            }
            2 => {
                validate_unique_json(&raw)?;
                let Verified {
                    version: 2,
                    approval,
                    fetched_sha256,
                    files,
                } = json(&raw, Verify::EvidenceJson)?
                else {
                    return Err(Verify::VerifiedVersion.refuse());
                };
                if approval.get("size_bytes").is_none() {
                    return Err(Verify::SizeField.refuse());
                }
                let approval =
                    Approval::deserialize(approval).map_err(|_| Verify::ApprovalSchema.refuse())?;
                files.iter().try_for_each(FilePin::check)?;
                Self {
                    approval,
                    input: Input::Verified {
                        files,
                        fetched_sha256,
                    },
                }
            }
            _ => return Err(Code::Unsupported),
        };
        let approval = &manifest.approval;
        if approval.id != id
            || !valid_source_id(id)
            || !matches!(
                approval.origin.as_str(),
                "starter" | "proposed-by-agent" | "added-by-human"
            )
            || approval.status != "approved"
            || approval.url.trim().is_empty()
            || approval.revision.trim().is_empty()
            || approval.license.trim().is_empty()
            || approval.license_evidence_url.trim().is_empty()
        {
            return Err(Verify::Approval.refuse());
        }
        let mut paths = BTreeSet::new();
        for (path, digest, bytes, _) in manifest.files() {
            if path_name(path).is_none()
                || !paths.insert(path)
                || inventory
                    .listed
                    .get(&digest)
                    .is_none_or(|object| object.kind != Kind::FetchedFile || object.bytes != bytes)
            {
                return Err(Verify::ManifestFile.refuse());
            }
        }
        if paths.is_empty() {
            return Err(Verify::ManifestFiles.refuse());
        }
        Ok(manifest)
    }

    fn files(&self) -> impl Iterator<Item = (&str, Hash, u64, Hash)> {
        let (legacy, verified): (&[File], &[FilePin]) = match &self.input {
            Input::Legacy { files, .. } => (files, &[]),
            Input::Verified { files, .. } => (&[], files),
        };
        legacy
            .iter()
            .map(|file| (file.path.as_str(), file.digest, file.bytes, file.sha256))
            .chain(
                verified
                    .iter()
                    .map(|file| (file.path.as_str(), file.digest, file.bytes, file.sha256)),
            )
    }

    fn transform(&self) -> u16 {
        match self.input {
            Input::Legacy { .. } => 1,
            Input::Verified { .. } => 2,
        }
    }

    fn stored_bytes(&self) -> Result<u64, Code> {
        self.files().try_fold(0u64, |sum, (_, _, bytes, _)| {
            sum.checked_add(bytes).ok_or(Code::TooLarge)
        })
    }

    pub(super) fn check(&self, directory: &Root, entries: &[Value]) -> Result<(), Code> {
        let approval = &self.approval;
        let entry = source_entry(entries, &approval.id)?;
        if entry["origin"] != approval.origin
            || entry["url"] != approval.url
            || entry["revision"] != approval.revision
            || entry["license"] != approval.license
            || entry["license_evidence_url"] != approval.license_evidence_url
            || entry["size_bytes"].as_u64() != approval.size_bytes
            || entry["decided_by"] != approval.decided_by
            || entry["decided_at"].as_u64() != Some(approval.decided_at)
        {
            return Err(Code::PermissionDenied);
        }
        let Input::Legacy { files, git } = &self.input else {
            return self.check_verified(directory, entry);
        };
        check_source_policy_for_size(directory, entry, None)?;
        if let Some(git) = git {
            let pin = &entry["fetch_pin"];
            let suffixes = pin["extensions"].as_array().ok_or(Code::PermissionDenied)?;
            if pin["git"] != approval.revision
                || git.extensions.is_empty()
                || !git
                    .extensions
                    .iter()
                    .all(|suffix| suffix.starts_with('.') && !suffix.contains(['/', '\\']))
                || suffixes.len() != git.extensions.len()
                || suffixes
                    .iter()
                    .zip(&git.extensions)
                    .any(|(value, suffix)| value != suffix)
            {
                return Err(Code::PermissionDenied);
            }
            return Ok(());
        }
        let pinned = entry["fetch_pin"].as_array();
        let correct = if let Some(pins) = pinned {
            pins.len() == files.len()
                && pins.iter().zip(files).all(|(pin, file)| {
                    pin.as_object().is_some_and(|fields| fields.len() == 3)
                        && pin["path"] == file.path
                        && pin["bytes"].as_u64() == Some(file.bytes)
                        && pin["sha256"] == super::hex(file.sha256)
                })
        } else {
            // A content-addressed single-file approval supplies its own pin.
            let [file] = files.as_slice() else {
                return Err(Code::PermissionDenied);
            };
            entry["fetch_pin"].is_null()
                && approval.revision == super::hex(file.sha256)
                && approval.url.rsplit('/').next() == Some(&file.path)
        };
        if !correct {
            return Err(Code::PermissionDenied);
        }
        Ok(())
    }

    fn check_verified(&self, directory: &Root, entry: &Value) -> Result<(), Code> {
        let Input::Verified {
            files,
            fetched_sha256,
        } = &self.input
        else {
            return Err(Verify::VerifiedInput.refuse());
        };
        let expected = Pin::deserialize(&entry["fetch_pin"]).map_err(|_| Code::PermissionDenied)?;
        let total = expected.check(self.approval.size_bytes)?;
        if expected.files.len() != files.len()
            || !expected.files.iter().zip(files).all(|(expected, staged)| {
                expected.path == staged.path
                    && expected.bytes == staged.bytes
                    && expected.sha256 == staged.sha256
                    && expected.codec == staged.codec
                    && expected.format == staged.format
                    && expected.column == staged.column
            })
        {
            return Err(Verify::FilePins.refuse());
        }
        check_source_policy_for_size(directory, entry, Some(total))?;
        let markers = directory
            .open_dir("fetch-pins")
            .map_err(super::super::storage)?;
        super::super::private::check_private_dir(&markers).map_err(super::super::storage)?;
        let raw =
            super::super::private::read(&markers, &format!("{}.json", self.approval.id), 2 << 20)
                .map_err(super::super::storage)?;
        if <Hash>::from(Sha256::digest(&raw)) != *fetched_sha256 {
            return Err(Verify::MarkerDigest.refuse());
        }
        validate_unique_json(&raw)?;
        let marker: Marker = json(&raw, Verify::EvidenceJson)?;
        let approval = serde_json::to_value(&self.approval).map_err(|_| Code::Internal)?;
        if marker.version != 2 || marker.approval != approval || marker.files != expected.files {
            return Err(Verify::Marker.refuse());
        }
        Ok(())
    }

    fn source(&self, source: &Source) -> Result<(), Code> {
        let bytes = self.stored_bytes()?;
        if source.revision != self.approval.revision
            || source.license != self.approval.license
            || source.source_bytes != bytes
        {
            return Err(Verify::SourceApproval.refuse());
        }
        Ok(())
    }

    pub(super) fn verify_files(&self, inventory: &mut Inventory<'_>) -> Result<(), Code> {
        if let Input::Legacy {
            files,
            git: Some(git),
        } = &self.input
        {
            return git.verify(&self.approval.revision, files, inventory);
        }
        let mut buffer = [0; BLOCK];
        for (_, digest, _, sha256) in self.files() {
            let mut reader = inventory.reader(Kind::FetchedFile, digest)?;
            while reader.read(&mut buffer).map_err(io_code)? != 0 {}
            if reader.finish()? != sha256 {
                return Err(Verify::FileDigest.refuse());
            }
        }
        Ok(())
    }
}

impl GitProof {
    fn verify(
        &self,
        revision: &str,
        files: &[File],
        inventory: &mut Inventory<'_>,
    ) -> Result<(), Code> {
        let commit = inventory.read(Kind::GitObject, self.commit)?;
        let oid_len = match revision.len() {
            40 => 20,
            64 => 32,
            _ => return Err(Verify::RevisionWidth.refuse()),
        };
        if git_id("commit", &commit, oid_len) != revision {
            return Err(Verify::CommitId.refuse());
        }
        let top = std::str::from_utf8(
            commit
                .split(|byte| *byte == b'\n')
                .next()
                .unwrap_or_default(),
        )
        .map_err(|_| Verify::CommitEncoding.refuse())?
        .strip_prefix("tree ")
        .ok_or_else(|| Verify::TreeHeader.refuse())?;
        let trees = self
            .trees
            .iter()
            .map(|tree| (tree.id.as_str(), tree.digest))
            .collect::<BTreeMap<_, _>>();
        if trees.len() != self.trees.len() {
            return Err(Verify::UniqueTree.refuse());
        }
        let mut used = BTreeSet::new();
        let mut pending = vec![(String::new(), top.to_owned())];
        let mut files = files.iter();
        while let Some((parent, id)) = pending.pop() {
            live(inventory.deadline)?;
            let digest = *trees
                .get(id.as_str())
                .ok_or_else(|| Verify::TreeEntry.refuse())?;
            let tree = inventory.read(Kind::GitObject, digest)?;
            if git_id("tree", &tree, oid_len) != id {
                return Err(Verify::TreeId.refuse());
            }
            used.insert(digest);
            let entries = tree_entries(&tree, oid_len)?;
            for (name, entry) in &entries {
                if matches!(entry.mode, b"100644" | b"100755")
                    && self.extensions.iter().any(|suffix| name.ends_with(suffix))
                {
                    let file = files.next().ok_or_else(|| Verify::TreeFile.refuse())?;
                    if file.path != format!("{parent}{name}") {
                        return Err(Verify::TreePath.refuse());
                    }
                    let bytes = inventory.read(Kind::FetchedFile, file.digest)?;
                    if git_id("blob", &bytes, oid_len) != hex_id(entry.id)
                        || <[u8; 32]>::from(Sha256::digest(&bytes)) != file.sha256
                    {
                        return Err(Verify::Blob.refuse());
                    }
                }
            }
            for (name, entry) in entries.into_iter().rev() {
                if entry.mode == b"40000" {
                    pending.push((format!("{parent}{name}/"), hex_id(entry.id)));
                }
            }
        }
        if files.next().is_some() || used.len() != trees.len() {
            return Err(Verify::TreeCoverage.refuse());
        }
        Ok(())
    }
}

struct TreeEntry<'a> {
    mode: &'a [u8],
    id: &'a [u8],
}

fn tree_entries(mut bytes: &[u8], oid_len: usize) -> Result<BTreeMap<&str, TreeEntry<'_>>, Code> {
    let mut entries = BTreeMap::new();
    while !bytes.is_empty() {
        let separator = bytes
            .iter()
            .position(|byte| *byte == b' ')
            .ok_or_else(|| Verify::TreeMode.refuse())?;
        let (mode, rest) = bytes.split_at(separator);
        let rest = &rest[1..];
        let end = rest
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| Verify::TreeTerminator.refuse())?;
        let (name, rest) = rest.split_at(end);
        let name = std::str::from_utf8(name).map_err(|_| Verify::TreeUtf8.refuse())?;
        let (id, rest) = rest[1..]
            .split_at_checked(oid_len)
            .ok_or_else(|| Verify::TreeIdLength.refuse())?;
        if !matches!(
            mode,
            b"40000" | b"100644" | b"100755" | b"120000" | b"160000"
        ) || name.contains(['/', '\\'])
            || matches!(name, "" | "." | ".." | ".git")
            || entries.insert(name, TreeEntry { mode, id }).is_some()
        {
            return Err(Verify::TreeName.refuse());
        }
        bytes = rest;
    }
    Ok(entries)
}

fn hex_id(id: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    id.iter()
        .flat_map(|byte| {
            [
                DIGITS[usize::from(byte >> 4)] as char,
                DIGITS[usize::from(byte & 15)] as char,
            ]
        })
        .collect()
}

fn git_id(kind: &str, raw: &[u8], oid_len: usize) -> String {
    let header = format!("{kind} {}\0", raw.len());
    if oid_len == 20 {
        hex_id(&sha1(header.as_bytes(), raw))
    } else {
        let mut hash = Sha256::new();
        hash.update(header);
        hash.update(raw);
        hex_id(&hash.finalize())
    }
}

pub(super) fn check_sources(
    directory: &Root,
    entries: &[Value],
    review: &Review,
    inventory: &mut Inventory<'_>,
) -> Result<Vec<Manifest>, Code> {
    let heldout: Heldout = json(
        &inventory.read(Kind::Heldout, review.heldout)?,
        Verify::HeldoutSchema,
    )?;
    if heldout.origin != review.provision || heldout.sources.is_empty() {
        return Err(Verify::FetchedHeldout.refuse());
    }
    let mut manifests = BTreeMap::new();
    for held in &heldout.sources {
        if manifests
            .insert(held.id.as_str(), (held.fetched, None))
            .is_some()
        {
            return Err(Verify::UniqueHeldSource.refuse());
        }
    }
    for source in &review.sources {
        let digest = source.fetched.ok_or_else(|| Verify::FetchDigest.refuse())?;
        let slot = manifests.entry(&source.id).or_insert((digest, None));
        if slot.0 != digest {
            return Err(Verify::SharedManifest.refuse());
        }
        slot.1 = Some(source);
    }
    let mut newest = 1;
    let mut reviewed = Vec::new();
    let mut minimum_output = 0u128;
    let mut file_reads = 0u128;
    for (id, (digest, source)) in manifests {
        let manifest = Manifest::read(inventory, digest, id)?;
        manifest.check(directory, entries)?;
        newest = newest.max(manifest.transform());
        if let Some(source) = source {
            manifest.source(source)?;
        }
        let visits = u128::from(source.is_some())
            + u128::from(heldout.sources.iter().any(|held| held.id == id));
        file_reads += u128::from(manifest.stored_bytes()?) * (1 + visits);
        if let Input::Verified { files, .. } = &manifest.input {
            // Seeking replay rereads at least the two markers and footer length
            // after checking the whole file. Projected data is metered at read time.
            file_reads += 12
                * visits
                * files
                    .iter()
                    .filter(|file| file.format == Format::Parquet)
                    .count() as u128;
            minimum_output += files
                .iter()
                .filter(|file| file.codec == Codec::None && file.format != Format::Parquet)
                .map(|file| u128::from(file.bytes) * visits)
                .sum::<u128>();
        }
        reviewed.push(manifest);
    }
    if newest != review.transform_version {
        return Err(Verify::TransformVersion.refuse());
    }
    if newest == 2 {
        check_inventory(&heldout, &reviewed, review, inventory)?;
        let limits = review.budget.fetch_limits.ok_or(Code::PermissionDenied)?;
        if minimum_output > u128::from(limits.output_bytes) {
            return Err(Code::TooLarge);
        }
        if file_reads > u128::from(inventory.remaining.get()) {
            return Err(Code::LimitExceeded);
        }
    }
    Ok(reviewed)
}

fn check_inventory(
    heldout: &Heldout,
    manifests: &[Manifest],
    review: &Review,
    inventory: &Inventory<'_>,
) -> Result<(), Code> {
    heldout.check_header(review)?;
    heldout
        .split
        .as_ref()
        .ok_or_else(|| Verify::Split.refuse())?
        .fraction()?;
    if !heldout
        .sources
        .windows(2)
        .all(|pair| pair[0].id < pair[1].id)
    {
        return Err(Verify::HeldSourceOrder.refuse());
    }
    let ordinals = |items: &[usize]| items.windows(2).all(|pair| pair[0] < pair[1]);
    let count = heldout.sources.iter().try_fold(0u64, |total, source| {
        if !ordinals(&source.retained) {
            return Err(Verify::HeldRecordOrder.refuse());
        }
        total
            .checked_add(source.retained.len() as u64)
            .ok_or(Code::TooLarge)
    })?;
    if count == 0 {
        return Err(Verify::HeldRecords.refuse());
    }
    let mut expected = BTreeSet::new();
    let mut require = |kind, digest, bytes: Option<u128>| {
        let object = inventory
            .listed
            .get(&digest)
            .ok_or_else(|| Verify::ObjectEntry.refuse())?;
        if object.kind != kind || bytes.is_some_and(|bytes| bytes != u128::from(object.bytes)) {
            return Err(Verify::ExpectedObject.refuse());
        }
        expected.insert(digest);
        Ok(())
    };
    require(Kind::Heldout, review.heldout, None)?;
    require(
        Kind::HeldoutTokens,
        heldout.tokens,
        Some((u128::from(heldout.targets) + u128::from(count)) * 4),
    )?;
    require(
        Kind::Index,
        heldout.index,
        Some((u128::from(count) + 1) * 8),
    )?;
    require(Kind::Catalog, review.catalog, None)?;
    for held in &heldout.sources {
        require(Kind::Fetched, held.fetched, None)?;
    }
    for source in &review.sources {
        if !ordinals(&source.retained) || source.retained.is_empty() || source.bytes % 4 != 0 {
            return Err(Verify::FetchedRows.refuse());
        }
        require(
            Kind::Fetched,
            source.fetched.ok_or_else(|| Verify::FetchDigest.refuse())?,
            None,
        )?;
        require(Kind::Tokens, source.content, Some(u128::from(source.bytes)))?;
        require(
            Kind::Index,
            source.index,
            Some((source.retained.len() as u128 + 1) * 8),
        )?;
    }
    for manifest in manifests {
        for (_, digest, bytes, _) in manifest.files() {
            require(Kind::FetchedFile, digest, Some(u128::from(bytes)))?;
        }
        if let Input::Legacy { git: Some(git), .. } = &manifest.input {
            require(Kind::GitObject, git.commit, None)?;
            for tree in &git.trees {
                require(Kind::GitObject, tree.digest, None)?;
            }
        }
    }
    for run in &review.runs {
        for step in &run.steps {
            require(Kind::Job, step.job, None)?;
            require(Kind::Reply, step.reply, None)?;
        }
    }
    if expected.len() != inventory.listed.len() {
        return Err(Verify::InventoryCoverage.refuse());
    }
    Ok(())
}

/// Apply the versioned text transform to the exact approved file bytes.
fn documents(
    file: &File,
    raw: &[u8],
    git: bool,
    mut read: impl FnMut(&str, &str) -> Result<(), Code>,
) -> Result<(), Code> {
    let path = file.path.as_str();
    let name = path
        .rsplit('/')
        .next()
        .ok_or_else(|| Verify::FetchPath.refuse())?;
    if git {
        if raw.len() <= 1 << 20
            && let Ok(text) = std::str::from_utf8(raw)
        {
            let text = text.replace("\r\n", "\n").replace('\r', "\n");
            read(path, &format!("// {path}\n{text}"))?;
        }
        return Ok(());
    }
    let mut row = |number: usize, value: &Value| {
        if let Some(text) = value["text"]
            .as_str()
            .filter(|text| !text.trim().is_empty())
        {
            let fallback = || format!("{name}:{number}");
            let id = match &value["id"] {
                Value::String(id) => id.clone(),
                Value::Number(number) => number.to_string(),
                Value::Null if value.get("id").is_none() => fallback(),
                _ => return Err(Verify::DocumentId.refuse()),
            };
            read(&id, text)?;
        }
        Ok(())
    };
    if path.ends_with(".jsonl") {
        let text = std::str::from_utf8(raw).map_err(|_| Verify::FetchedUtf8.refuse())?;
        for (number, line) in text.lines().enumerate() {
            if let Ok(value) = serde_json::from_str(line) {
                row(number, &value)?;
            }
        }
    } else if path.ends_with(".json") {
        let value: Value = json(raw, Verify::EvidenceJson)?;
        let values = value.as_array().or_else(|| value["data"].as_array());
        for (number, value) in values
            .ok_or_else(|| Verify::DocumentList.refuse())?
            .iter()
            .enumerate()
        {
            row(number, value)?;
        }
    } else if path.ends_with(".txt") || path.ends_with(".md") {
        read(
            name,
            &String::from_utf8_lossy(raw)
                .replace("\r\n", "\n")
                .replace('\r', "\n"),
        )?;
    } else {
        return Err(Code::Unsupported);
    }
    Ok(())
}

fn visit(
    manifest: &Manifest,
    inventory: &mut Inventory<'_>,
    split: &Split,
    replay: Option<&Replay<'_>>,
    mut record: impl FnMut(usize, &str, &str) -> Result<(), Code>,
) -> Result<(), Code> {
    let mut number = 0usize;
    let mut names = BTreeSet::new();
    let deadline = inventory.deadline;
    let mut accept = |name: &str, text: &str| {
        live(deadline)?;
        if let Some(replay) = replay {
            replay.resources.check(name.len() as u128 + 1024)?;
        }
        if name.contains('\0') || !names.insert(name.to_owned()) {
            return Err(Verify::UniqueDocument.refuse());
        }
        if split.max_records.is_none_or(|max| (number as u64) < max) {
            record(number, name, text)?;
        }
        number = number.checked_add(1).ok_or(Code::TooLarge)?;
        Ok(())
    };
    match &manifest.input {
        Input::Legacy { files, git } => {
            for file in files {
                let raw = inventory.read(Kind::FetchedFile, file.digest)?;
                if <Hash>::from(Sha256::digest(&raw)) != file.sha256 {
                    return Err(Verify::FileDigest.refuse());
                }
                documents(file, &raw, git.is_some(), &mut accept)?;
            }
        }
        Input::Verified { files, .. } => {
            let replay = replay.ok_or(Code::PermissionDenied)?;
            for file in files {
                let mut reader = inventory.reader(Kind::FetchedFile, file.digest)?;
                let result = if file.format == Format::Parquet {
                    let mut reader = reader.seekable(file.sha256)?;
                    let result = parquet::read(&mut reader, file, replay, |_, name, text| {
                        accept(name, text)
                    })?;
                    reader.finish()?;
                    result
                } else {
                    let result =
                        replay.byte_stream(&mut reader, file, BLOCK, |_, name, text| {
                            accept(name, text)
                        })?;
                    if reader.finish()? != file.sha256 {
                        return Err(Verify::FileDigest.refuse());
                    }
                    result
                };
                if result != file.result {
                    return Err(Verify::ReplayResult.refuse());
                }
            }
        }
    }
    Ok(())
}

/// Compare two separately pinned prepared streams through their terminal offsets.
struct Prepared<'a> {
    tokens: BufReader<Checked<'a>>,
    index: BufReader<Checked<'a>>,
    words: u64,
    consumed: u64,
}

impl<'a> Prepared<'a> {
    fn open(
        inventory: &mut Inventory<'a>,
        token_kind: Kind,
        token_hash: Hash,
        index_hash: Hash,
        records: usize,
        resources: &Resources,
    ) -> Result<Self, Code> {
        let bytes = inventory
            .listed
            .get(&token_hash)
            .ok_or_else(|| Verify::TokenObject.refuse())?
            .bytes;
        let index = inventory
            .listed
            .get(&index_hash)
            .ok_or_else(|| Verify::IndexObject.refuse())?;
        let index_bytes = (records as u128 + 1) * 8;
        if bytes % 4 != 0 || u128::from(index.bytes) != index_bytes {
            return Err(Verify::PreparedSizes.refuse());
        }
        resources.check((2 * BLOCK) as u128 + 256)?;
        let tokens = BufReader::with_capacity(BLOCK, inventory.reader(token_kind, token_hash)?);
        let index = BufReader::with_capacity(BLOCK, inventory.reader(Kind::Index, index_hash)?);
        let mut streams = Self {
            tokens,
            index,
            words: bytes / 4,
            consumed: 0,
        };
        if streams.offset()? != 0 {
            return Err(Verify::FirstOffset.refuse());
        }
        Ok(streams)
    }

    fn offset(&mut self) -> Result<u64, Code> {
        let mut word = [0; 8];
        self.index.read_exact(&mut word).map_err(io_code)?;
        Ok(u64::from_le_bytes(word))
    }

    fn compare(&mut self, wire: &[u8]) -> Result<(), Code> {
        let end = self
            .consumed
            .checked_add(wire.len() as u64 / 4)
            .ok_or(Code::TooLarge)?;
        if end > self.words || self.offset()? != end {
            return Err(Verify::RecordEnd.refuse());
        }
        let mut buffer = [0; BLOCK];
        for chunk in wire.chunks(BLOCK) {
            let buffer = &mut buffer[..chunk.len()];
            self.tokens.read_exact(buffer).map_err(io_code)?;
            if buffer != chunk {
                return Err(Verify::PreparedTokens.refuse());
            }
        }
        self.consumed = end;
        Ok(())
    }

    fn finish(mut self) -> Result<Hash, Code> {
        use std::io::BufRead as _;
        if self.consumed != self.words
            || !self.tokens.fill_buf().map_err(io_code)?.is_empty()
            || !self.index.fill_buf().map_err(io_code)?.is_empty()
        {
            return Err(Verify::StreamEnd.refuse());
        }
        self.tokens.into_inner().finish()?;
        self.index.into_inner().finish()
    }
}

/// Derive the frozen selection before checking the training sources in plan order.
pub(super) fn reproduce(
    review: &Review,
    heldout: &Heldout,
    inventory: &mut Inventory<'_>,
    excluded: &Exclusion,
    encode: impl Fn(&str) -> Result<Vec<u32>, Code>,
) -> Result<(), Code> {
    let resources = Resources::new(inventory.memory, inventory.deadline, inventory.stop.clone());
    let encode = |text: &str| {
        if text.len() > nacre_text::MAX_BYTES {
            return Err(Code::TooLarge);
        }
        let bytes = nacre_text::Tokenizer::encoding_scratch_bytes(text.len(), None)
            .ok_or(Code::TooLarge)?;
        resources.check(bytes as u128)?;
        let ids = encode(text)?;
        let len = ids.len().checked_mul(4).ok_or(Code::TooLarge)?;
        resources.check(len as u128 + 64)?;
        let mut wire = Vec::new();
        wire.try_reserve_exact(len)
            .map_err(|_| Code::LimitExceeded)?;
        wire.extend(ids.into_iter().flat_map(u32::to_le_bytes));
        if !valid_ids(&wire) {
            return Err(Verify::TokenIds.refuse());
        }
        Ok(wire)
    };
    heldout.check_header(review)?;
    let split = heldout
        .split
        .as_ref()
        .ok_or_else(|| Verify::Split.refuse())?;
    let fraction = split.fraction()?;
    let output = std::cell::Cell::new(
        review
            .budget
            .fetch_limits
            .map_or(0, |limits| limits.output_bytes),
    );
    let replay = review.budget.fetch_limits.map(|limits| Replay {
        limits,
        remaining: &output,
        resources: &resources,
    });
    let count = heldout.sources.iter().try_fold(0usize, |total, source| {
        total
            .checked_add(source.retained.len())
            .ok_or(Code::TooLarge)
    })?;
    let mut prepared = Prepared::open(
        inventory,
        Kind::HeldoutTokens,
        heldout.tokens,
        heldout.index,
        count,
        &resources,
    )?;
    if prepared.words.checked_sub(count as u64) != Some(heldout.targets) {
        return Err(Verify::TargetCount.refuse());
    }
    let mut previous = None;
    let mut frozen = Exclusion::default();
    let mut remaining = split.tokens;
    for held in &heldout.sources {
        if previous.is_some_and(|previous: &str| previous >= held.id.as_str()) {
            return Err(Verify::HeldSourceOrder.refuse());
        }
        previous = Some(&held.id);
        let manifest = Manifest::read(inventory, held.fetched, &held.id)?;
        let mut retained = held.retained.iter().copied();
        visit(
            &manifest,
            inventory,
            split,
            replay.as_ref(),
            |number, name, text| {
                if !selected(fraction, &held.id, name) {
                    return Ok(());
                }
                let wire = encode(text)?;
                let key = nacre_codec::contributor_text::key(text);
                let sequence = *blake3::hash(&wire).as_bytes();
                let count = wire.len() as u64 / 4;
                if wire.len() < 13 * 4
                    || count > remaining
                    || excluded.collides_named(&wire, key, name)
                    || frozen.texts.contains(&key)
                    || frozen.sequences.contains(&sequence)
                {
                    return Ok(());
                }
                if retained.next() != Some(number) {
                    return Err(Verify::SelectedHeldout.refuse());
                }
                prepared.compare(&wire)?;
                remaining -= count;
                resources.check(u128::from(count) * 48 + 4096)?;
                frozen.include(&wire, Some(key));
                frozen
                    .names
                    .insert(nacre_codec::contributor_text::key(name));
                Ok(())
            },
        )?;
        if retained.next().is_some() {
            return Err(Verify::HeldoutCoverage.refuse());
        }
    }
    prepared.finish()?;

    for source in &review.sources {
        let manifest = Manifest::read(
            inventory,
            source.fetched.ok_or_else(|| Verify::FetchDigest.refuse())?,
            &source.id,
        )?;
        let mut prepared = Prepared::open(
            inventory,
            Kind::Tokens,
            source.content,
            source.index,
            source.retained.len(),
            &resources,
        )?;
        if source.bytes != prepared.words * 4 {
            return Err(Verify::PreparedLength.refuse());
        }
        let mut expected = source.retained.iter().copied();
        visit(
            &manifest,
            inventory,
            split,
            replay.as_ref(),
            |number, name, text| {
                if selected(fraction, &source.id, name) {
                    return Ok(());
                }
                let wire = encode(text)?;
                let key = nacre_codec::contributor_text::key(text);
                if wire.is_empty()
                    || excluded.collides_named(&wire, key, name)
                    || frozen.collides_named(&wire, key, name)
                {
                    return Ok(());
                }
                if expected.next() != Some(number) {
                    return Err(Verify::SelectedTraining.refuse());
                }
                prepared.compare(&wire)
            },
        )?;
        if expected.next().is_some() || prepared.finish()? != source.index_sha256 {
            return Err(Verify::TrainingCoverage.refuse());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::local::{private, roots::tests::TestTree};

    use super::super::super::super::{REVIEW_BYTES, hex};
    use super::*;

    #[test]
    fn fetched_inputs_replay_the_frozen_split_and_recheck_approvals() {
        replay_fixture(ReplayFixture::Legacy);
    }

    #[test]
    fn verified_fetched_inputs_replay_two_passes_and_recheck_the_marker() {
        replay_fixture(ReplayFixture::Gzip);
    }

    #[test]
    fn verified_fetched_parquet_replays_frozen_and_training_records_from_the_staged_file() {
        replay_fixture(ReplayFixture::Parquet);
    }

    #[test]
    fn verified_fetched_visit_drains_to_eof_after_the_selection_cap() {
        use super::super::verified::tests::{bzip2, gzip};

        drains_after_cap(Codec::Gzip, "gz", gzip, 8);
        drains_after_cap(Codec::Bzip2, "bz2", bzip2, 3);
    }

    fn drains_after_cap(
        codec: Codec,
        suffix: &str,
        encode: impl Fn(&[&[u8]]) -> Vec<u8>,
        trailer_offset: usize,
    ) {
        use super::super::verified::tests::{limits, pin, resources};
        let tree = TestTree::new();
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let staged = data.create_dir("staged").unwrap();
        let resources = resources();
        let limits = limits();
        let output = std::cell::Cell::new(limits.output_bytes);
        let replay = Replay {
            limits,
            remaining: &output,
            resources: &resources,
        };
        let good = encode(&[br#"{"id":"same","text":"ok"}"#]);
        let mut corrupt = encode(&[b"{\"id\":\"last\",\"text\":\"ok\"}\n", b""]);
        let trailer = corrupt.len() - trailer_offset;
        corrupt[trailer] ^= 1;
        for (next, intact) in [(&good, true), (&corrupt, false)] {
            let inputs = [
                (format!("one/data.jsonl.{suffix}"), &good),
                (format!("two/data.jsonl.{suffix}"), next),
            ];
            let files = inputs
                .into_iter()
                .map(|(path, raw)| {
                    let mut file = pin(&path, codec, Format::Lines, raw);
                    if intact || path.starts_with("one/") {
                        file.result = replay
                            .byte_stream(raw.as_slice(), &file, 1, |_, _, _| Ok(()))
                            .unwrap();
                    }
                    private::replace(&staged, &hex(file.digest), raw).unwrap();
                    file
                })
                .collect::<Vec<_>>();
            let objects = files
                .iter()
                .map(|file| {
                    (
                        file.digest,
                        json!({
                            "kind":"fetched-file","bytes":file.bytes,"digest":file.digest,
                        }),
                    )
                })
                .collect::<BTreeMap<_, _>>();
            let review = json!({
                "version":1,"provision":"fetched","principal":"local","network":0,"fork":0,
                "work":vec![0;32],"filing":vec![0;32],"parent_rules":vec![0;32],"parent_manifest":vec![0;32],
                "payload":vec![0;32],"payload_bytes":1,"method":"gradient","seed":0,
                "budget":{"device_millis":30000,"memory_bytes":1000000,"read_bytes":1000000},
                "tokenizer":vec![0;32],"catalog":vec![0;32],"heldout":vec![0;32],"transform_version":2,
                "sources":[],"runs":[],"objects":objects.into_values().collect::<Vec<_>>(),
            });
            private::replace(
                &staged,
                "review.json",
                &serde_json::to_vec(&review).unwrap(),
            )
            .unwrap();
            private::replace(&staged, "edit-payload.nbe", b"x").unwrap();
            let (review, _) = Review::read(&staged).unwrap();
            let approval = serde_json::from_value(json!({
                "id":"shard","origin":"starter","url":"https://example.test/data.jsonl",
                "revision":"r","license":"cc0","license_evidence_url":"https://example.test/license",
                "size_bytes":null,"status":"approved","decided_by":"human","decided_at":100,
            })).unwrap();
            let manifest = Manifest {
                approval,
                input: Input::Verified {
                    files,
                    fetched_sha256: [0; 32],
                },
            };
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            let memory = nacre_host::alloc::Scope::new(1_000_000);
            let mut inventory =
                Inventory::new(&staged, &review, 1_000_000, (&memory, deadline), 1).unwrap();
            let split = Split {
                fraction: "0.5".into(),
                tokens: 100,
                max_records: Some(1),
            };
            let mut names = Vec::new();
            assert_eq!(
                visit(
                    &manifest,
                    &mut inventory,
                    &split,
                    Some(&replay),
                    |_, name, _| {
                        names.push(name.to_owned());
                        Ok(())
                    }
                ),
                Err(Code::Unverified)
            );
            assert_eq!(names, ["same"]);
            if !intact {
                private::remove(&staged, &hex(*blake3::hash(next).as_bytes())).unwrap();
            }
        }
    }

    #[test]
    fn verified_fetched_approval_rejects_an_altered_column_pin() {
        use super::super::verified::{IdType, tests::pin};

        let tree = TestTree::new();
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let contributor = data.create_dir("contributor").unwrap();
        let approval: Approval = serde_json::from_value(json!({
            "id":"table","origin":"starter","url":"https://example.test/table.parquet",
            "revision":"r","license":"cc0","license_evidence_url":"https://example.test/license",
            "size_bytes":4,"status":"approved","decided_by":"human","decided_at":100,
        }))
        .unwrap();
        let mut file = pin("table.parquet", Codec::None, Format::Parquet, b"PAR1");
        file.column = Some("text".into());
        file.result.row_groups = Some(vec![]);
        file.result.id_type = Some(IdType::Absent);
        file.result.page_bytes = Some(0);
        let mut entry = serde_json::to_value(&approval).unwrap();
        entry["fetch_pin"] = json!({"version":2,"files":[{"path":"table.parquet","bytes":4,
            "sha256":hex(file.sha256),"codec":"none-v1","format":"parquet-v1","column":"changed"}]});
        let manifest = Manifest {
            approval,
            input: Input::Verified {
                files: vec![file],
                fetched_sha256: [0; 32],
            },
        };
        assert_eq!(
            manifest.check(&contributor, &[entry]),
            Err(Code::Unverified)
        );
    }

    enum ReplayFixture {
        Legacy,
        Gzip,
        Parquet,
    }

    fn replay_fixture(fixture: ReplayFixture) {
        use super::super::verified::tests::{gzip, limits, pin, resources};

        let tree = TestTree::new();
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let contributor = data.create_dir("contributor").unwrap();
        let staged = data.create_dir("staged").unwrap();
        let mut objects = BTreeMap::new();
        let mut save = |kind, bytes: &[u8]| {
            let digest = if kind == "tokens" {
                let mut hash = nacre_work::model::data_hasher(bytes.len() as u64);
                hash.update(bytes);
                hash.finalize()
            } else {
                *blake3::hash(bytes).as_bytes()
            };
            if objects
                .insert(
                    digest,
                    json!({"kind":kind,"bytes":bytes.len(),"digest":digest}),
                )
                .is_none()
            {
                private::replace(&staged, &hex(digest), bytes).unwrap();
            }
            digest
        };
        let held_name = (0..100)
            .map(|index| format!("held-{index}"))
            .find(|name| selected(b"5", "shard", name))
            .unwrap();
        let train_name = (0..100)
            .map(|index| format!("train-{index}"))
            .find(|name| !selected(b"5", "shard", name))
            .unwrap();
        let raw = format!(
            "{}\n{}\n",
            json!({"id":held_name,"text":"held"}),
            json!({"id":train_name,"text":"train"})
        );
        let (stored, transform) = match fixture {
            ReplayFixture::Legacy => (raw.into_bytes(), None),
            ReplayFixture::Gzip => (
                gzip(&[raw.as_bytes(), b""]),
                Some(("data.jsonl.gz", Codec::Gzip, Format::Lines)),
            ),
            ReplayFixture::Parquet => (
                parquet::tests::with_ids(&[&held_name, &train_name], &["held", "train"]),
                Some(("data.parquet", Codec::None, Format::Parquet)),
            ),
        };
        let verified = transform.is_some();
        let sha256 = Sha256::digest(&stored).into();
        let revision = if verified {
            "0123456789abcdef0123456789abcdef01234567".into()
        } else {
            hex(sha256)
        };
        let approval = json!({
            "id":"shard","origin":"starter","url":"https://example.test/data.jsonl",
            "revision":revision,"license":"cc0","license_evidence_url":"https://example.test/license",
            "size_bytes":stored.len(),"status":"approved","decided_by":"policy","decided_at":100,
        });
        let mut entry = approval.clone();
        let raw_digest = save("fetched-file", &stored);
        let mut output_bytes = 0;
        let fetched = if let Some((path, codec, format)) = transform {
            let mut row = json!({"path":path,"bytes":stored.len(),"sha256":hex(sha256),
                "codec":codec,"format":format});
            if format == Format::Parquet {
                row["column"] = json!("text");
            }
            let files = json!([row]);
            entry["fetch_pin"] = json!({"version":2,"files":files});
            let markers = contributor.create_dir("fetch-pins").unwrap();
            let marker =
                serde_json::to_vec(&json!({"version":2,"approval":approval,"files":files}))
                    .unwrap();
            private::replace(&markers, "shard.json", &marker).unwrap();
            let resources = resources();
            let limits = limits();
            let remaining = std::cell::Cell::new(limits.output_bytes);
            let replay = Replay {
                limits,
                remaining: &remaining,
                resources: &resources,
            };
            let mut file = pin(path, codec, format, &stored);
            let result = if format == Format::Parquet {
                file.column = Some("text".into());
                parquet::read(
                    &mut std::io::Cursor::new(&stored),
                    &file,
                    &replay,
                    |_, _, _| Ok(()),
                )
            } else {
                replay.byte_stream(stored.as_slice(), &file, BLOCK, |_, _, _| Ok(()))
            }
            .unwrap();
            output_bytes = 2 * (result.decoded_bytes + result.page_bytes.unwrap_or(0));
            let mut staged = json!({"members":result.members,"decoded_bytes":result.decoded_bytes,
                "decoded_sha256":result.decoded_sha256,"records":result.records,
                "records_sha256":result.records_sha256});
            if format == Format::Parquet {
                staged["row_groups"] = json!(result.row_groups.unwrap());
                staged["id_type"] = json!("string");
                staged["page_bytes"] = json!(result.page_bytes.unwrap());
            }
            row["sha256"] = json!(sha256);
            row["digest"] = json!(raw_digest);
            row["result"] = staged;
            save("fetched", &serde_json::to_vec(&json!({
                "version":2,"approval":approval,"fetched_sha256":<Hash>::from(Sha256::digest(&marker)),
                "files":[row],
            })).unwrap())
        } else {
            save("fetched", &serde_json::to_vec(&json!({
                "version":1,"approval":approval,"files":[{"path":"data.jsonl","bytes":stored.len(),
                    "sha256":sha256,"digest":raw_digest}],
            })).unwrap())
        };
        let mut frozen_sources = vec![json!({"id":"shard","fetched":fetched,"retained":[0]})];
        let empty_frozen = verified.then(|| {
            let empty = b"\n";
            let sha256 = <Hash>::from(Sha256::digest(empty));
            let digest = save("fetched-file", empty);
            let approval = json!({
                "id":"unused","origin":"starter","url":"https://example.test/empty.jsonl",
                "revision":hex(sha256),"license":"cc0","license_evidence_url":"https://example.test/license",
                "size_bytes":empty.len(),"status":"approved","decided_by":"policy","decided_at":100,
            });
            let fetched = save("fetched", &serde_json::to_vec(&json!({
                "version":1,"approval":approval,"files":[{"path":"empty.jsonl","bytes":empty.len(),
                    "sha256":sha256,"digest":digest}],
            })).unwrap());
            frozen_sources.push(json!({"id":"unused","fetched":fetched,"retained":[]}));
            approval
        });
        let save_entries = |entry: &Value, extra: Option<&Value>| {
            let sources = std::iter::once(entry).chain(extra).collect::<Vec<_>>();
            private::replace(
                &contributor,
                "sources.json",
                &serde_json::to_vec(&json!({"version":1,"sources":sources})).unwrap(),
            )
            .unwrap();
        };
        let save_entry = |entry: &Value| save_entries(entry, empty_frozen.as_ref());
        save_entry(&entry);
        private::replace(
            &contributor,
            "source-policy.json",
            br#"{"version":1,"licenses":["CC0"]}"#,
        )
        .unwrap();
        let encode = |text: &str| match text {
            "held" => Ok((1u32..14).collect::<Vec<_>>()),
            "train" => Ok((21u32..34).collect::<Vec<_>>()),
            _ => Err(Code::Unverified),
        };
        let wire = |text| {
            encode(text)
                .unwrap()
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect::<Vec<_>>()
        };
        let held_tokens = save("heldout-tokens", &wire("held"));
        let tokens = save("tokens", &wire("train"));
        let bytes = wire("train").len();
        let offset_bytes = [0u64.to_le_bytes(), 13u64.to_le_bytes()].concat();
        let index = save("index", &offset_bytes);
        let catalog = if verified {
            save("catalog", b"{}")
        } else {
            [0; 32]
        };
        let heldout = save(
            "heldout",
            &serde_json::to_vec(&json!({
                "origin":"fetched","tokenizer":vec![0;32],"catalog":catalog,
                "tokens":held_tokens,"index":index,"targets":12,"length":2,"windows":4,
                "sources":frozen_sources,
                "split":{"fraction":"0.5","tokens":13},
            }))
            .unwrap(),
        );
        let mut review = json!({
            "version":1,"provision":"fetched","principal":"local","network":0,"fork":0,
            "work":vec![0;32],"filing":vec![0;32],"parent_rules":vec![0;32],"parent_manifest":vec![0;32],
            "payload":vec![0;32],"payload_bytes":1,"method":"gradient","seed":0,
            "budget":{"device_millis":30000,"memory_bytes":1000000,"read_bytes":1000000},
            "tokenizer":vec![0;32],"catalog":catalog,"heldout":heldout,"transform_version":if verified {2} else {1},
            "sources":[{"id":"shard","revision":revision,"license":"cc0","source_bytes":stored.len(),
                "content":tokens,"bytes":bytes,"index":index,"index_sha256":<[u8;32]>::from(Sha256::digest(&offset_bytes)),
                "weight":1.0,"fetched":fetched,"retained":[1]}],
            "runs":[],"objects":objects.into_values().collect::<Vec<_>>(),
        });
        if verified {
            review["budget"]["fetch_limits"] = json!({
                "output_bytes":output_bytes,"ratio":100,"record_bytes":65536,"depth":32,
            });
        }
        private::replace(
            &staged,
            "review.json",
            &serde_json::to_vec(&review).unwrap(),
        )
        .unwrap();
        private::replace(&staged, "edit-payload.nbe", b"x").unwrap();
        assert!(private::read(&staged, "review.json", REVIEW_BYTES).is_ok());
        let (mut review, _) = Review::read(&staged).unwrap();
        private::replace(
            &contributor,
            "fetched-generation.json",
            &serde_json::to_vec(&json!({
                "version":1,"network":0,"fork":0,"heldout":heldout,
            }))
            .unwrap(),
        )
        .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let memory = nacre_host::alloc::Scope::new(1_000_000);
        let mut inventory =
            Inventory::new(&staged, &review, 1_000_000, (&memory, deadline), 1).unwrap();
        let approvals = super::super::check_sources(&data, &review, &mut inventory).unwrap();
        let held = super::super::heldout(&review, &mut inventory).unwrap();
        assert_eq!(held.windows(), Ok(4));
        reproduce(
            &review,
            &held,
            &mut inventory,
            &Exclusion::default(),
            encode,
        )
        .unwrap();
        assert_eq!(
            inventory.used.len() + usize::from(verified),
            inventory.listed.len()
        );

        if verified {
            use crate::local::training_host::{Grant, teacher::Provision};

            let mut authority: Grant = serde_json::from_value(json!({
                "principal":"local","network":0,"fork":0,"account":vec![0;32],
                "work":vec![0;32],"filing":vec![0;32],"requests":4,"expiry":100,
                "fees":0,"device_millis":30000,"opening_millis":250,
                "provision":"fetched","teacher_build":["gradient"],
            }))
            .unwrap();
            assert!(!review.check_transform(&authority));
            authority.fetch_limits = review.budget.fetch_limits;
            assert!(review.check_transform(&authority));
            authority.fetch_limits.as_mut().unwrap().ratio -= 1;
            assert!(!review.check_transform(&authority));
            authority.fetch_limits = review.budget.fetch_limits;
            review.provision = Provision::Teacher;
            assert!(!review.check_transform(&authority));
            review.provision = Provision::Fetched;

            let mut withdrawn = empty_frozen.clone().unwrap();
            withdrawn["status"] = "withdrawn".into();
            for extra in [Some(&withdrawn), None] {
                save_entries(&entry, extra);
                assert_eq!(
                    super::super::reapprove(&data, &review, &approvals),
                    Err(Code::PermissionDenied)
                );
            }
            save_entry(&entry);

            let mut changed = entry.clone();
            changed.as_object_mut().unwrap().remove("fetch_pin");
            save_entry(&changed);
            assert_eq!(
                super::super::reapprove(&data, &review, &approvals),
                Err(Code::PermissionDenied)
            );
            save_entry(&entry);
            let markers = contributor.open_dir("fetch-pins").unwrap();
            let marker = private::read(&markers, "shard.json", REVIEW_BYTES).unwrap();
            private::replace(&markers, "shard.json", &[marker.as_slice(), b" "].concat()).unwrap();
            assert_eq!(
                super::super::reapprove(&data, &review, &approvals),
                Err(Code::Unverified)
            );
            private::replace(&markers, "shard.json", &marker).unwrap();

            review.transform_version = 1;
            let mut inventory =
                Inventory::new(&staged, &review, 1_000_000, (&memory, deadline), 1).unwrap();
            assert!(matches!(
                super::super::check_sources(&data, &review, &mut inventory),
                Err(Code::Unverified)
            ));
            review.transform_version = 2;

            let bad_offsets = [0u64.to_le_bytes(), 12u64.to_le_bytes()].concat();
            private::replace(&staged, &hex(index), &bad_offsets).unwrap();
            let mut inventory =
                Inventory::new(&staged, &review, 1_000_000, (&memory, deadline), 1).unwrap();
            assert_eq!(
                reproduce(
                    &review,
                    &held,
                    &mut inventory,
                    &Exclusion::default(),
                    encode
                ),
                Err(Code::Unverified)
            );
            private::replace(&staged, &hex(index), &offset_bytes).unwrap();
        }

        review.sources[0].retained[0] = 0;
        let mut inventory =
            Inventory::new(&staged, &review, 1_000_000, (&memory, deadline), 1).unwrap();
        assert_eq!(
            reproduce(
                &review,
                &held,
                &mut inventory,
                &Exclusion::default(),
                encode
            ),
            Err(Code::Unverified)
        );
        private::replace(
            &contributor,
            "source-policy.json",
            br#"{"version":1,"licenses":["other"]}"#,
        )
        .unwrap();
        assert_eq!(
            super::super::reapprove(&data, &review, &approvals),
            Err(Code::PermissionDenied)
        );
        private::replace(
            &contributor,
            "fetched-generation.json",
            &serde_json::to_vec(&json!({
                "version":1,"network":0,"fork":0,"heldout":vec![0;32],
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            super::super::reapprove(&data, &review, &approvals),
            Err(Code::StaleReference)
        );
    }
}
