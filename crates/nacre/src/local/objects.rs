//! Private, immutable storage for exact, owner-checked local references.

use std::cell::Cell;
use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs::{File, TryLockError};
use std::io::{self, BufReader, Read, Seek};
use std::io::{BufWriter, Write};
use std::marker::PhantomData;
#[cfg(unix)]
use std::os::unix::fs::FileExt;

use nacre_codec::{Encode, Hash};
use nacre_crypto::Net;
use nacre_exam::{CatalogCopy, CatalogReadBudget, CatalogSource, CatalogStream, ObjectKey};
use nacre_order::node::{At, Coordinator, ReadPin, Select};
use nacre_store::Manifest;
#[cfg(unix)]
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};

use crate::{
    failure::{Failure, RefusalReason},
    status::{CatalogFile, catalog_io, read_catalog_bytes},
};

use super::{
    branch,
    codec::Value,
    manifest::schema::Code,
    owners::{self, Codec, Context, Result},
    roots::Root,
};

use super::journal::storage::{Directory, PrivateFile, disk_space, file_len, sync_dir};
#[cfg(unix)]
use super::{
    private,
    roots::{FILE_FLAGS, FILE_MODE, WriterLock},
};
#[cfg(windows)]
use nacre_host::windows::lease::Lease as WriterLock;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
const STAGED: &str = "incoming";
const WRITER: &str = "writer";
#[cfg(unix)]
const READ_ONLY: Mode = Mode::RUSR;
const PART_BYTES: u32 = 1_048_576;
pub(super) const BALANCE_PROOF: &str = "BalanceProof";
/// State records and quotes that other reads hand out by reference.
const RECORDS: [&str; 4] = ["SessionRecord", "BountyRecord", "Proposal", "Announcement"];
/// A record stays readable for the reversible blocks after its read. Later
/// the read that returned the reference gives a current one.
const RECORD_BLOCKS: u64 = 24;
const ISSUED_RECORDS: usize = 4096;
pub(super) const ITEM_DISPUTE: &str = "ItemDispute";

/// Read typed inventory files in an approved operator directory.
pub(crate) struct DiskCatalog {
    root: Root,
}

impl DiskCatalog {
    pub(crate) fn new(root: Root) -> Self {
        Self { root }
    }

    /// Inventory filename shared by the catalog builder and genesis staging.
    pub(crate) fn relative_path(key: ObjectKey) -> String {
        format!("{}-{}", key.kind as u8, hex(key.id))
    }

    fn open(
        &self,
        key: ObjectKey,
        max_bytes: usize,
        overlength: impl FnOnce() -> nacre_exam::Error,
    ) -> nacre_exam::Result<Option<CatalogFile>> {
        let file = match self.root.open_read(&Self::relative_path(key)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(catalog_io(error)),
        };
        CatalogFile::checked(file, max_bytes, overlength).map(Some)
    }
}

impl CatalogSource for DiskCatalog {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        let Some(mut file) = self.open(key, max_bytes.min(key.kind.max_bytes()), || {
            nacre_exam::Error::WrongCopy(key)
        })?
        else {
            return Ok(None);
        };
        let length = file.length();
        read_catalog_bytes(&mut file, length, key).map(Some)
    }

    fn fetch_metered(
        &mut self,
        key: ObjectKey,
        max_bytes: usize,
        budget: &mut dyn CatalogReadBudget,
    ) -> nacre_exam::Result<Option<Vec<u8>>> {
        let max_bytes = max_bytes.min(key.kind.max_bytes());
        let Some(file) = self.open(key, max_bytes, || nacre_exam::Error::WrongCopy(key))? else {
            return Ok(None);
        };
        let CatalogStream { length, mut reader } = file.reserve(max_bytes, budget)?;
        read_catalog_bytes(&mut reader, length, key).map(Some)
    }

    fn stage_copy_metered(
        &mut self,
        key: ObjectKey,
        max_bytes: usize,
        budget: &mut dyn CatalogReadBudget,
    ) -> nacre_exam::Result<Option<CatalogCopy>> {
        let Some(CatalogStream { length, mut reader }) =
            self.open_metered(key, max_bytes, budget)?
        else {
            return Ok(None);
        };
        if length <= key.kind.max_bytes() {
            read_catalog_bytes(&mut reader, length, key)
                .and_then(|raw| CatalogCopy::from_wire(key, raw))
                .map(Some)
        } else {
            verify_catalog_overlength(key, length as u64, &mut reader).map(Some)
        }
    }

    fn open_metered<'a>(
        &mut self,
        key: ObjectKey,
        max_bytes: usize,
        budget: &'a mut dyn CatalogReadBudget,
    ) -> nacre_exam::Result<Option<CatalogStream<'a>>> {
        let Some(file) = self.open(key, max_bytes, staging_copy_capacity)? else {
            return Ok(None);
        };
        file.reserve(max_bytes, budget).map(Some)
    }
}

pub(crate) fn staging_copy_capacity() -> nacre_exam::Error {
    nacre_exam::Error::Storage("local staging copy capacity".into())
}

fn verify_catalog_overlength(
    key: ObjectKey,
    length: u64,
    input: &mut dyn Read,
) -> nacre_exam::Result<CatalogCopy> {
    let mut input = VerifyReader { input, error: None };
    let copy = CatalogCopy::verify_overlength(key, length, &mut input);
    match input.error {
        Some(error) => Err(catalog_io(error)),
        None => copy,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Reference {
    owner: &'static str,
    bytes: u64,
    id: Hash,
}

impl Reference {
    pub(crate) fn declared(kind: &str, bytes: u64, id: Hash) -> Result<Self> {
        Ok(Self {
            owner: owners::codec(kind)?.name,
            bytes,
            id,
        })
    }

    /// Resolve the exact case-sensitive type in a closed manifest reference.
    pub(crate) fn from_value(value: &Value, expected: &str) -> Result<Self> {
        let fields = value.as_object().ok_or(Code::InvalidArgument)?;
        let kind = value.get("type").and_then(Value::as_str);
        if fields.len() != 3 || kind != Some(expected) {
            return Err(Code::InvalidArgument);
        }
        let bytes = value
            .get("bytes")
            .and_then(Value::as_str)
            .ok_or(Code::InvalidArgument)?;
        let count = bytes.parse::<u64>().map_err(|_| Code::InvalidArgument)?;
        if count.to_string() != bytes {
            return Err(Code::InvalidArgument);
        }
        let text = value
            .get("id")
            .and_then(Value::as_str)
            .ok_or(Code::InvalidArgument)?;
        let id = blake3::Hash::from_hex(text).map_err(|_| Code::InvalidArgument)?;
        if id.to_hex().as_str() != text {
            return Err(Code::InvalidArgument);
        }
        Self::declared(expected, count, *id.as_bytes())
    }

    pub(crate) fn into_value(self) -> Value {
        Value::Object(
            [
                ("type".into(), Value::String(self.owner.into())),
                ("bytes".into(), Value::String(self.bytes.to_string())),
                ("id".into(), Value::String(hex(self.id))),
            ]
            .into(),
        )
    }

    pub(super) fn kind(self) -> &'static str {
        self.owner
    }

    pub(crate) fn bytes(self) -> u64 {
        self.bytes
    }

    pub(crate) fn id(self) -> Hash {
        self.id
    }
}

pub(crate) struct ObjectStore {
    dir: Directory,
    _writer: WriterLock,
    /// Counted from disk on the first item-proof publication after open,
    /// and again after a job's ItemDispute copy is removed.
    item_proofs: Cell<Option<ProofUsage>>,
    item_proof_limit: ProofUsage,
    // Keyed by principal, genesis and record ID.
    issued_records: BTreeMap<(Hash, Hash, Hash), IssuedRecord>,
    pub(super) exam_inventory: super::exam_inventory::Cache,
    #[cfg(test)]
    publication_sync_error: Option<io::Error>,
}

struct IssuedRecord {
    origin: At,
    issued_at: u64,
    reference: Reference,
}

/// `chain/item-proof` keeps at most this many ItemDispute objects and
/// bytes in the private object store. Nothing reclaims them automatically,
/// so existing references and chain evidence stay readable. Only a new
/// digest is charged, and it is refused at the limit until space is freed
/// (spec 13 §2).
const ITEM_PROOF_LIMIT: ProofUsage = ProofUsage {
    files: 4096,
    bytes: 256 << 20,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ProofUsage {
    files: u64,
    bytes: u64,
}

impl ProofUsage {
    /// Every stored ItemDispute object, whichever principal or import owns
    /// it, so the bound holds across restarts and operator removals.
    #[cfg(unix)]
    fn scan(dir: &File) -> io::Result<Self> {
        let kind = format!("-{ITEM_DISPUTE}-");
        let mut usage = Self::default();
        for entry in fs::Dir::read_from(dir)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if name.len() != 64 + kind.len() + 64 || name.get(64..64 + kind.len()) != Some(&kind) {
                continue;
            }
            let stat = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
            usage.files = usage.files.saturating_add(1);
            usage.bytes = usage.bytes.saturating_add(stat.st_size.max(0) as u64);
        }
        Ok(usage)
    }

    /// The same count from the NTFS enumeration of the object directory.
    #[cfg(windows)]
    fn scan(dir: &Directory) -> io::Result<Self> {
        let kind = format!("-{ITEM_DISPUTE}-");
        let mut names = Vec::new();
        dir.entries(|entry| {
            if let Some(name) = entry.name.to_str()
                && name.len() == 64 + kind.len() + 64
                && name.get(64..64 + kind.len()) == Some(&kind)
            {
                names.push(name.to_owned());
            }
            Ok(())
        })?;
        let mut usage = Self::default();
        for name in names {
            // An entry removed since the enumeration no longer counts.
            let Some(stamp) = dir.probe(&nacre_host::windows::files::Name::text(&name)?)? else {
                continue;
            };
            usage.files = usage.files.saturating_add(1);
            usage.bytes = usage.bytes.saturating_add(stamp.length);
        }
        Ok(usage)
    }

    fn admit(self, bytes: u64, limit: Self) -> Result<Self> {
        let next = Self {
            files: self.files.saturating_add(1),
            bytes: self.bytes.saturating_add(bytes),
        };
        if next.files > limit.files || next.bytes > limit.bytes {
            return Err(Code::LimitExceeded);
        }
        Ok(next)
    }
}

/// An owner-checked copy opened through the current scope. The descriptor
/// stays private and read-only. Publication never replaces its inode.
#[derive(Debug)]
pub(crate) struct VerifiedObject<'a> {
    file: PrivateFile,
    reference: Reference,
    _scope: PhantomData<&'a ObjectStore>,
}

impl ObjectStore {
    pub(crate) fn open(data: &Root) -> Result<Self> {
        let dir = data.objects_dir().map_err(storage_error)?;
        #[cfg(unix)]
        let writer = {
            private::check_directory(&dir).map_err(storage_error)?;
            let writer = open_file(&dir, WRITER, OFlags::CREATE | OFlags::RDWR, FILE_MODE)
                .map_err(storage_error)?;
            let writer = match WriterLock::acquire(writer) {
                Ok(writer) => writer,
                Err(TryLockError::WouldBlock) => return Err(Code::Busy),
                Err(TryLockError::Error(error)) => return Err(storage_error(error)),
            };
            remove_staged(&dir).map_err(storage_error)?;
            writer
        };
        #[cfg(windows)]
        let writer = windows::open_writer(&dir)?;
        sync_dir(&dir).map_err(storage_error)?;
        Ok(Self {
            dir,
            _writer: writer,
            item_proofs: Cell::new(None),
            item_proof_limit: ITEM_PROOF_LIMIT,
            issued_records: BTreeMap::new(),
            exam_inventory: Default::default(),
            #[cfg(test)]
            publication_sync_error: None,
        })
    }

    /// The caller supplies the authenticated principal and the resolved read
    /// pin. The manifest is needed for validating a published ExportIndex.
    pub(crate) fn scoped<'a, D>(
        &'a mut self,
        principal: &str,
        pin: &'a ReadPin<'_, D>,
        manifest: Option<&'a Manifest>,
    ) -> Scope<'a> {
        self.scope(principal, Context::from_pin(pin, manifest))
    }

    fn scope<'a>(&'a mut self, principal: &str, context: Context<'a>) -> Scope<'a> {
        Scope {
            store: self,
            key: scope_key(principal_key(principal), &context),
            context,
        }
    }

    /// Resolve a current, principal-scoped import (including prospective transactions).
    pub(super) fn resolve_import<D>(
        &self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        reference: Reference,
    ) -> Result<VerifiedObject<'_>> {
        let context = Context::from_pin(pin, None);
        let scope = scope_key(principal_key(principal), &context);
        self.resolve(scope, &context, reference.kind(), reference)
    }

    /// Wallet proofs and ordinary imports are both bound to the given pin.
    pub(super) fn resolve_balance_proof<D>(
        &self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        reference: Reference,
    ) -> Result<VerifiedObject<'_>> {
        let context = Context::from_pin(pin, None);
        let scope = proof_scope(BALANCE_PROOF, principal, context.genesis)?;
        match self.resolve(scope, &context, BALANCE_PROOF, reference) {
            Err(Code::NotFound) => self.resolve_import(principal, pin, reference),
            result => result,
        }
    }

    /// Public evidence is scoped to the principal and genesis across appends.
    pub(super) fn read_item_dispute<D>(
        &self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        reference: Reference,
    ) -> Result<Vec<u8>> {
        let context = Context::from_pin(pin, None);
        let scope = proof_scope(ITEM_DISPUTE, principal, context.genesis)?;
        let object = match self.resolve(scope, &context, ITEM_DISPUTE, reference) {
            Err(Code::NotFound) => self.resolve_import(principal, pin, reference)?,
            result => result?,
        };
        let mut bytes = Vec::new();
        object.copy_to(&mut bytes)?;
        Ok(bytes)
    }

    pub(super) fn retain_published<D>(
        &mut self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        reference: Reference,
        input: &mut dyn Read,
    ) -> Result<Reference> {
        let context = published_context(pin, reference)?;
        let genesis = context.genesis;
        let retained = self
            .scope(principal, context)
            .retain_checked(reference, input)?;
        if RECORDS.contains(&retained.kind()) {
            let key = (principal_key(principal), genesis, retained.id());
            let at = pin.at();
            // Keep the oldest selected copy so detaching a later copy leaves
            // the refreshed reference readable.
            let origin = if let Some(record) = self.issued_records.get(&key)
                && record.reference == retained
                && record.origin.height < at.height
                && pin
                    .ancestor(record.origin.height)
                    .map_err(|error| branch::read_code(&error))?
                    == record.origin
            {
                record.origin
            } else {
                at
            };
            if self.issued_records.len() == ISSUED_RECORDS
                && !self.issued_records.contains_key(&key)
                && let Some(oldest) = self
                    .issued_records
                    .iter()
                    .min_by_key(|(_, record)| record.issued_at)
                    .map(|(&key, _)| key)
            {
                self.issued_records.remove(&oldest);
            }
            self.issued_records.insert(
                key,
                IssuedRecord {
                    origin,
                    issued_at: pin.published_head().height,
                    reference: retained,
                },
            );
        }
        Ok(retained)
    }

    pub(super) fn resolve_published<D>(
        &self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        reference: Reference,
    ) -> Result<VerifiedObject<'_>> {
        let context = published_context(pin, reference)?;
        let scope = scope_key(principal_key(principal), &context);
        self.resolve(scope, &context, reference.owner, reference)
    }

    pub(super) fn retain_balance_proof<D>(
        &mut self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        reference: Reference,
        input: &mut dyn Read,
    ) -> Result<Reference> {
        if reference.owner != BALANCE_PROOF {
            return Err(Code::Internal);
        }
        let context = Context::from_pin(pin, None);
        Scope {
            key: proof_scope(BALANCE_PROOF, principal, context.genesis)?,
            store: self,
            context,
        }
        .retain_checked(reference, input)
    }

    pub(super) fn publish_item_proof<D>(
        &mut self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        proof: &[u8],
    ) -> Result<Reference> {
        self.publish_item_proof_at(principal, &Context::from_pin(pin, None), proof)
    }

    pub(super) fn retain_imported_item_proof<D>(
        &mut self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        reference: Reference,
        input: &mut dyn Read,
    ) -> Result<Reference> {
        self.retain_item_proof_at(
            principal,
            &Context::from_pin(pin, None),
            reference.bytes,
            Some(reference.id),
            input,
        )
    }

    fn publish_item_proof_at(
        &mut self,
        principal: &str,
        context: &Context<'_>,
        mut proof: &[u8],
    ) -> Result<Reference> {
        self.retain_item_proof_at(principal, context, proof.len() as u64, None, &mut proof)
    }

    /// Keep a generated or imported proof under the same bounded scope.
    fn retain_item_proof_at(
        &mut self,
        principal: &str,
        context: &Context<'_>,
        bytes: u64,
        expected: Option<Hash>,
        input: &mut dyn Read,
    ) -> Result<Reference> {
        let scope = proof_scope(ITEM_DISPUTE, principal, context.genesis)?;
        self.install_item_proof(
            scope,
            context,
            owners::codec(ITEM_DISPUTE)?,
            bytes,
            expected,
            input,
        )
    }

    /// Install an ItemDispute in any scope, charging a new digest in that scope
    /// against both item-proof store bounds (spec 13 §2) before it is renamed
    /// into place.
    fn install_item_proof(
        &mut self,
        scope: Hash,
        context: &Context<'_>,
        codec: &'static Codec,
        bytes: u64,
        expected: Option<Hash>,
        input: &mut dyn Read,
    ) -> Result<Reference> {
        let usage = self.item_proof_usage()?;
        let limit = self.item_proof_limit;
        let mut charged = None;
        let published = self.install_admitted(
            scope,
            context,
            codec,
            bytes,
            expected,
            input,
            &mut |bytes| {
                charged = Some(usage.admit(bytes, limit)?);
                Ok(())
            },
        );
        self.item_proofs.set(match (&published, charged) {
            (Ok(_), charged) => Some(charged.unwrap_or(usage)),
            // A failure after the charge may still have renamed the object.
            (Err(_), Some(_)) => None,
            (Err(_), None) => Some(usage),
        });
        published
    }

    fn item_proof_usage(&mut self) -> Result<ProofUsage> {
        match self.item_proofs.get() {
            Some(usage) => Ok(usage),
            None => {
                let usage = ProofUsage::scan(&self.dir).map_err(storage_error)?;
                self.item_proofs.set(Some(usage));
                Ok(usage)
            }
        }
    }

    /// Whether `copies` more ItemDispute objects of `bytes` each fit both
    /// item-proof store bounds. An import checks every copy it still has to
    /// install before it stages the first one (spec 13 §2).
    pub(super) fn item_proof_room(&mut self, copies: u64, bytes: u64) -> Result<()> {
        let limit = self.item_proof_limit;
        (0..copies).try_fold(self.item_proof_usage()?, |usage, _| {
            usage.admit(bytes, limit)
        })?;
        Ok(())
    }

    /// Whether the principal's evidence scope already holds this proof.
    pub(super) fn has_item_proof<D>(
        &self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        reference: Reference,
    ) -> Result<bool> {
        let context = Context::from_pin(pin, None);
        let scope = proof_scope(ITEM_DISPUTE, principal, context.genesis)?;
        match self.resolve(scope, &context, ITEM_DISPUTE, reference) {
            Ok(_) => Ok(true),
            Err(Code::NotFound) => Ok(false),
            Err(error) => Err(error),
        }
    }

    #[cfg(all(test, unix))]
    pub(super) fn limit_item_proofs(&mut self, files: u64, bytes: u64) {
        self.item_proof_limit = ProofUsage { files, bytes };
    }

    pub(super) fn resolve_block_proof<S: CatalogSource, D: Clone>(
        &self,
        principal: &str,
        net: Net,
        node: &Coordinator<S, D>,
        (kind, id): (&str, Hash),
        charge_verification: impl FnOnce(u64) -> Result<()>,
    ) -> Result<VerifiedObject<'_>> {
        let genesis = node
            .read(Select::Height(0))
            .map_err(|error| branch::read_code(&error))?;
        let head = genesis.snapshot().head;
        if (head.network, head.fork) != (net.network_id(), net.fork_id()) {
            return Err(Code::NotFound);
        }
        let scope = proof_scope(kind, principal, genesis.genesis().hash())?;
        let mut reference = Reference::declared(kind, 0, id)?;
        let mut file = self.open_reference_file(scope, reference)?;
        reference.bytes = file_len(&file).map_err(storage_error)?;

        // These proof formats start with a u16 version and the checked block ID.
        // Use the ID only to find the pin, then verify the entire file there.
        let mut block = [0; 32];
        if reference.bytes < 2 + block.len() as u64 {
            return Err(Code::Unverified);
        }
        file.read_exact_at(&mut block, 2).map_err(storage_error)?;
        let pin = match node.read_published_block(block) {
            Ok(pin) => pin,
            // A recorded mismatch outlives its target's selection. Verify it
            // on the checked head against the retained target header, as
            // `chain/item-proof` produced it (spec 13 §2; spec 11 §6.3).
            Err(nacre_order::node::Failure::WrongBranch) if kind == ITEM_DISPUTE => {
                let head = node
                    .read(Select::Head)
                    .map_err(|error| branch::read_code(&error))?;
                head.retained_item_header(block).ok_or(Code::NotFound)?;
                head
            }
            Err(nacre_order::node::Failure::WrongBranch) => return Err(Code::NotFound),
            Err(error) => return Err(branch::read_code(&error)),
        };
        let context = Context::from_pin(&pin, None);
        let codec = owners::codec(reference.owner)?;
        codec.check_length(&context, reference.bytes)?;
        charge_verification(reference.bytes)?;
        Self::verify_file(&mut file, &context, codec, reference)?;
        Ok(VerifiedObject {
            file,
            reference,
            _scope: PhantomData,
        })
    }

    /// Read a recently issued record at its original checked block.
    pub(super) fn resolve_record<S: CatalogSource, D: Clone>(
        &self,
        principal: &str,
        node: &Coordinator<S, D>,
        head: &ReadPin<'_, D>,
        id: Hash,
        charge_verification: impl FnOnce(&str, u64) -> Result<()>,
    ) -> Result<VerifiedObject<'_>> {
        let genesis = head.genesis().hash();
        let principal = principal_key(principal);
        let top = head.at().height;
        if let Some(record) = self.issued_records.get(&(principal, genesis, id))
            && top.saturating_sub(record.issued_at) <= RECORD_BLOCKS
            && record.origin.height <= top
            && head
                .ancestor(record.origin.height)
                .map_err(|error| branch::read_code(&error))?
                == record.origin
        {
            let scope = object_scope(OBJECT_SCOPE, principal, genesis, record.origin);
            match self.open_object(scope, record.reference) {
                Ok(file) => {
                    return self.verify_record(
                        node,
                        head,
                        record.origin,
                        file,
                        record.reference,
                        charge_verification,
                    );
                }
                Err(Code::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        // Recent files retained before the index was built are still readable.
        for height in (top.saturating_sub(RECORD_BLOCKS)..=top).rev() {
            let at = head
                .ancestor(height)
                .map_err(|error| branch::read_code(&error))?;
            let scope = object_scope(OBJECT_SCOPE, principal, genesis, at);
            for kind in RECORDS {
                let mut reference = Reference::declared(kind, 0, id)?;
                let file = match self.open_reference_file(scope, reference) {
                    Err(Code::NotFound) => continue,
                    file => file?,
                };
                reference.bytes = file_len(&file).map_err(storage_error)?;
                return self.verify_record(node, head, at, file, reference, charge_verification);
            }
        }
        Err(Code::NotFound)
    }

    fn verify_record<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        head: &ReadPin<'_, D>,
        origin: At,
        mut file: PrivateFile,
        reference: Reference,
        charge_verification: impl FnOnce(&str, u64) -> Result<()>,
    ) -> Result<VerifiedObject<'_>> {
        let pin = node
            .read_on(head.snapshot(), Select::At(origin))
            .map_err(|error| branch::read_code(&error))?;
        let context = Context::from_pin(&pin, None);
        let codec = owners::codec(reference.kind())?;
        codec.check_length(&context, reference.bytes)?;
        charge_verification(reference.kind(), reference.bytes)?;
        Self::verify_file(&mut file, &context, codec, reference)?;
        Ok(VerifiedObject {
            file,
            reference,
            _scope: PhantomData,
        })
    }

    pub(super) fn scoped_job<'a, D>(
        &'a mut self,
        principal: Hash,
        pin: &'a ReadPin<'_, D>,
    ) -> Scope<'a> {
        self.scoped_job_at(principal, Context::from_pin(pin, None))
    }

    pub(super) fn scoped_chat<'a, D>(
        &'a mut self,
        principal: Hash,
        pin: &'a ReadPin<'_, D>,
        job: Hash,
    ) -> Scope<'a> {
        let context = Context::from_pin(pin, None);
        Scope {
            store: self,
            key: chat_scope(job_scope(principal, context.genesis, context.at), job),
            context,
        }
    }

    pub(super) fn scoped_job_at<'a>(
        &'a mut self,
        principal: Hash,
        context: Context<'a>,
    ) -> Scope<'a> {
        Scope {
            store: self,
            key: job_scope(principal, context.genesis, context.at),
            context,
        }
    }

    pub(super) fn directory(&self) -> &Directory {
        &self.dir
    }

    pub(super) fn open_job(&self, scope: Hash, reference: Reference) -> Result<PrivateFile> {
        self.open_object(scope, reference)
    }

    pub(super) fn sync_jobs(&self) -> Result<()> {
        sync_dir(&self.dir).map_err(storage_error)
    }

    pub(super) fn remove_job(&self, scope: Hash, reference: Reference) -> Result<()> {
        // A removed ItemDispute copy no longer counts against the item-proof
        // store bounds. Count the usage from disk again, whatever the removal
        // leaves.
        if reference.owner == ITEM_DISPUTE {
            self.item_proofs.set(None);
        }
        self.remove_job_file(scope, reference)
    }

    #[cfg(unix)]
    fn remove_job_file(&self, scope: Hash, reference: Reference) -> Result<()> {
        let name = object_name(scope, reference);
        // Keep unexpected inodes as evidence. The checks are made under the
        // same private directory and writer lock used for object publication.
        match open_file(&self.dir, &name, OFlags::RDONLY, READ_ONLY) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(storage_error(error)),
        }
        match fs::unlinkat(&self.dir, name, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(storage_error(error.into())),
        }
    }

    #[cfg(windows)]
    fn remove_job_file(&self, scope: Hash, reference: Reference) -> Result<()> {
        windows::remove_object(&self.dir, &object_name(scope, reference)).map_err(storage_error)
    }

    fn sync_publication(&mut self) -> Result<()> {
        #[cfg(test)]
        if let Some(error) = self.publication_sync_error.take() {
            return Err(storage_error(error));
        }
        sync_dir(&self.dir).map_err(storage_error)
    }

    #[cfg(unix)]
    fn install(
        &mut self,
        scope: Hash,
        context: &Context<'_>,
        codec: &'static Codec,
        bytes: u64,
        expected: Option<Hash>,
        input: &mut dyn Read,
    ) -> Result<Reference> {
        // An imported ItemDispute is bounded like a generated one (spec 13 §2).
        if codec.name == ITEM_DISPUTE {
            return self.install_item_proof(scope, context, codec, bytes, expected, input);
        }
        self.install_admitted(scope, context, codec, bytes, expected, input, &mut |_| {
            Ok(())
        })
    }

    /// `admit` runs once for a verified object that is not yet stored,
    /// before it is renamed into place.
    #[cfg(unix)]
    #[allow(
        clippy::too_many_arguments,
        reason = "The install inputs plus the admission of a new object"
    )]
    fn install_admitted(
        &mut self,
        scope: Hash,
        context: &Context<'_>,
        codec: &'static Codec,
        bytes: u64,
        expected: Option<Hash>,
        input: &mut dyn Read,
        admit: &mut dyn FnMut(u64) -> Result<()>,
    ) -> Result<Reference> {
        codec.check_length(context, bytes)?;
        // A previous attempt can leave the private stage after a cleanup error.
        remove_staged(&self.dir).map_err(storage_error)?;
        // The stage becomes the published inode. Existing objects already
        // count against the free space on this directory's volume.
        let space = disk_space(&self.dir).map_err(storage_error)?;
        check_publication_space(
            bytes,
            space.allocation_block,
            space.available_bytes,
            space.free_inodes,
        )?;
        let stage = open_file(
            &self.dir,
            STAGED,
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY,
            FILE_MODE,
        )
        .map_err(storage_error)?;
        let result = (|| {
            let mut staging = Staging {
                input,
                output: BufWriter::new(stage),
                remaining: bytes,
            };
            let verified = verify_object(codec, context, bytes, &mut staging)
                .and_then(|id| staging.output.flush().map(|()| id).map_err(storage_error));
            // Discard buffered bytes after a verification or flush failure.
            let (stage, _) = staging.output.into_parts();
            let id = verified?;
            if expected.is_some_and(|expected| id != expected) {
                return Err(Code::Unverified);
            }
            let reference = Reference {
                owner: codec.name,
                bytes,
                id,
            };
            let name = object_name(scope, reference);
            match self.verify(scope, context, codec, reference) {
                Ok(_) => return Ok(reference),
                Err(Code::NotFound) => {}
                Err(error) => return Err(error),
            }
            admit(bytes)?;
            fs::fchmod(&stage, READ_ONLY)
                .map_err(io::Error::from)
                .map_err(storage_error)?;
            stage.sync_all().map_err(storage_error)?;
            drop(stage);
            fs::renameat(&self.dir, STAGED, &self.dir, name.as_str())
                .map_err(io::Error::from)
                .map_err(storage_error)?;
            Ok(reference)
        })();
        let cleanup = remove_staged(&self.dir);
        let reference = result?;
        cleanup.map_err(storage_error)?;
        self.sync_publication()?;
        Ok(reference)
    }

    fn resolve(
        &self,
        scope: Hash,
        context: &Context<'_>,
        kind: &str,
        reference: Reference,
    ) -> Result<VerifiedObject<'_>> {
        let file = self.verify(scope, context, owners::codec(kind)?, reference)?;
        Ok(VerifiedObject {
            file,
            reference,
            _scope: PhantomData,
        })
    }

    fn verify(
        &self,
        scope: Hash,
        context: &Context<'_>,
        codec: &'static Codec,
        reference: Reference,
    ) -> Result<PrivateFile> {
        if codec.name != reference.owner {
            return Err(Code::InvalidArgument);
        }
        codec.check_length(context, reference.bytes)?;
        let mut file = self.open_object(scope, reference)?;
        Self::verify_file(&mut file, context, codec, reference)?;
        Ok(file)
    }

    fn verify_file(
        file: &mut PrivateFile,
        context: &Context<'_>,
        codec: &'static Codec,
        reference: Reference,
    ) -> Result<()> {
        let id = verify_object(codec, context, reference.bytes, &mut BufReader::new(file))
            .map_err(|error| match error {
                Code::InvalidArgument | Code::TooLarge => Code::Unverified,
                error => error,
            })?;
        if id != reference.id {
            return Err(Code::Unverified);
        }
        Ok(())
    }

    fn open_object(&self, scope: Hash, reference: Reference) -> Result<PrivateFile> {
        let file = self.open_reference_file(scope, reference)?;
        if file_len(&file).map_err(storage_error)? != reference.bytes {
            return Err(Code::Unverified);
        }
        Ok(file)
    }

    fn open_reference_file(&self, scope: Hash, reference: Reference) -> Result<PrivateFile> {
        #[cfg(unix)]
        let file = open_file(
            &self.dir,
            &object_name(scope, reference),
            OFlags::RDONLY,
            READ_ONLY,
        );
        #[cfg(windows)]
        let file = windows::open_object(&self.dir, &object_name(scope, reference));
        file.map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => Code::NotFound,
            _ => storage_error(error),
        })
    }
}

/// A checked endpoint, including its genesis and full At, supplies a stable
/// namespace for historical reads and reopening across restarts.
pub(crate) struct Scope<'a> {
    store: &'a mut ObjectStore,
    context: Context<'a>,
    key: Hash,
}

impl Scope<'_> {
    /// Make a checked endpoint available by its declared reference.
    pub(crate) fn retain_checked(
        &mut self,
        reference: Reference,
        input: &mut dyn Read,
    ) -> Result<Reference> {
        match self.resolve(reference.owner, reference) {
            Ok(_) => {
                // A previous attempt can have renamed the verified file
                // before its directory sync failed.
                self.store.sync_publication()?;
                return Ok(reference);
            }
            Err(Code::NotFound) => {}
            Err(error) => return Err(error),
        }
        self.import(reference, input)
    }

    /// Import declared bytes from the approved path's opened reader.
    pub(crate) fn import(
        &mut self,
        expected: Reference,
        input: &mut dyn Read,
    ) -> Result<Reference> {
        let codec = owners::codec(expected.owner)?;
        self.store.install(
            self.key,
            &self.context,
            codec,
            expected.bytes,
            Some(expected.id),
            input,
        )
    }

    /// Install bytes produced by a local owner, deriving the exact reference.
    pub(crate) fn publish(
        &mut self,
        kind: &str,
        bytes: u64,
        input: &mut dyn Read,
    ) -> Result<Reference> {
        let codec = owners::codec(kind)?;
        self.store
            .install(self.key, &self.context, codec, bytes, None, input)
    }

    /// Check the type expected by the operation before resolving any bytes.
    pub(crate) fn resolve(&self, kind: &str, reference: Reference) -> Result<VerifiedObject<'_>> {
        self.store.resolve(self.key, &self.context, kind, reference)
    }
}

fn check_publication_space(
    bytes: u64,
    block: u128,
    available: u128,
    inodes: Option<u64>,
) -> Result<()> {
    if block == 0 {
        return Err(Failure::Refused(RefusalReason::MeasurementUnavailable).request_code());
    }
    // Reserve rounded data plus an allocation block for directory metadata.
    let required = u128::from(bytes)
        .div_ceil(block)
        .checked_add(1)
        .and_then(|blocks| blocks.checked_mul(block))
        .ok_or_else(|| Failure::StorageShort.request_code())?;
    if available < required || inodes == Some(0) {
        return Err(Failure::StorageShort.request_code());
    }
    Ok(())
}

fn verify_object(
    codec: &Codec,
    context: &Context<'_>,
    bytes: u64,
    input: &mut dyn Read,
) -> Result<Hash> {
    // Owner decoders may combine stream and format errors. Keep the stream
    // error until we can report it, including a write through Staging.
    let mut input = VerifyReader { input, error: None };
    let result = codec.verify(context, bytes, &mut input);
    match input.error {
        Some(error)
            if error.kind() != io::ErrorKind::UnexpectedEof || error.raw_os_error().is_some() =>
        {
            Err(storage_error(error))
        }
        _ => result,
    }
}

struct VerifyReader<'a> {
    input: &'a mut dyn Read,
    error: Option<io::Error>,
}

impl Read for VerifyReader<'_> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        match self.input.read(data) {
            Err(error) if error.kind() != io::ErrorKind::Interrupted => {
                let kind = error.kind();
                self.error.get_or_insert(error);
                Err(kind.into())
            }
            result => result,
        }
    }
}

/// Verify and stage the same stream. A decoder error leaves only an
/// unpublished file, including when a source has trailing data.
struct Staging<'a, W: io::Write> {
    input: &'a mut dyn Read,
    output: BufWriter<W>,
    remaining: u64,
}

impl<W: io::Write> Read for Staging<'_, W> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(data)?;
        // The codec also reads for EOF. Keep that probe out of the stage.
        let staged = self.remaining.min(n as u64) as usize;
        self.output.write_all(&data[..staged])?;
        self.remaining -= staged as u64;
        Ok(n)
    }
}

impl VerifiedObject<'_> {
    pub(super) fn bytes(&self) -> u64 {
        self.reference.bytes
    }

    /// Read a bounded byte range of the verified object. EOF is an empty part.
    pub(crate) fn read(&self, offset: u64, length: u32) -> Result<Vec<u8>> {
        if !(1..=PART_BYTES).contains(&length) || offset > self.reference.bytes {
            return Err(Code::InvalidArgument);
        }
        let len = (self.reference.bytes - offset).min(u64::from(length)) as usize;
        let mut data = vec![0; len];
        self.file
            .read_exact_at(&mut data, offset)
            .map_err(storage_error)?;
        Ok(data)
    }

    /// Consume the handle for a single streaming owner operation.
    pub(crate) fn copy_to(mut self, output: &mut dyn io::Write) -> Result<()> {
        self.file.rewind().map_err(storage_error)?;
        let bytes =
            io::copy(&mut self.file.take(self.reference.bytes), output).map_err(storage_error)?;
        if bytes != self.reference.bytes {
            return Err(Code::Unverified);
        }
        Ok(())
    }
}

#[cfg(unix)]
fn open_file(dir: &File, name: &str, flags: OFlags, mode: Mode) -> io::Result<PrivateFile> {
    let fd = fs::openat(dir, name, flags | FILE_FLAGS, mode)?;
    let stat = fs::fstat(&fd)?;
    if stat.st_nlink != 1
        || FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || Mode::from_raw_mode(stat.st_mode) != mode
        || stat.st_uid != nix::unistd::Uid::effective().as_raw()
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(fd.into())
}

#[cfg(unix)]
fn remove_staged(dir: &File) -> io::Result<()> {
    match fs::unlinkat(dir, STAGED, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn hex(hash: Hash) -> String {
    blake3::Hash::from_bytes(hash).to_hex().to_string()
}

fn principal_key(principal: &str) -> Hash {
    blake3::derive_key("nacre/local/object-principal/v1", principal.as_bytes())
}

fn published_context<'a, D>(pin: &'a ReadPin<'_, D>, reference: Reference) -> Result<Context<'a>> {
    let mut context = Context::from_pin(pin, None);
    if reference.kind() == "SignedTx" {
        context.parameters = pin
            .transaction_parameters()
            .map_err(|e| branch::read_code(&e))?;
    }
    Ok(context)
}

pub(super) fn chat_scope(scope: Hash, job: Hash) -> Hash {
    let mut hash = blake3::Hasher::new_derive_key("nacre/local/chat-output-scope/v1");
    hash.update(&scope);
    hash.update(&job);
    *hash.finalize().as_bytes()
}

const OBJECT_SCOPE: &str = "nacre/local/object-scope/v1";

fn scope_key(principal: Hash, context: &Context<'_>) -> Hash {
    object_scope(OBJECT_SCOPE, principal, context.genesis, context.at)
}

fn proof_scope(kind: &str, principal: &str, genesis: Hash) -> Result<Hash> {
    // The digest covers the proof's block ID, so a lookup by principal,
    // genesis and digest can recover the original pin across appends.
    let tag = match kind {
        BALANCE_PROOF => "nacre/local/balance-proof-scope/v1",
        ITEM_DISPUTE => "nacre/local/item-dispute-scope/v1",
        _ => return Err(Code::Internal),
    };
    let mut key = Vec::with_capacity(64);
    principal_key(principal).encode(&mut key);
    genesis.encode(&mut key);
    Ok(blake3::derive_key(tag, &key))
}

/// Job-owned files are independently reclaimable from general object imports.
pub(super) fn job_scope(principal: Hash, genesis: Hash, at: At) -> Hash {
    object_scope("nacre/local/job-object-scope/v1", principal, genesis, at)
}

fn object_scope(tag: &str, principal: Hash, genesis: Hash, at: At) -> Hash {
    let mut key = Vec::with_capacity(112);
    principal.encode(&mut key);
    genesis.encode(&mut key);
    at.network.encode(&mut key);
    at.fork.encode(&mut key);
    at.height.encode(&mut key);
    at.block_id.encode(&mut key);
    blake3::derive_key(tag, &key)
}

fn object_name(scope: Hash, reference: Reference) -> String {
    #[cfg(unix)]
    let owner = reference.owner;
    #[cfg(windows)]
    let owner = windows_owner_component(reference.owner);
    format!("{}-{owner}-{}", hex(scope), hex(reference.id))
}

#[cfg(any(test, windows))]
fn windows_owner_component(owner: &str) -> std::borrow::Cow<'_, str> {
    use std::fmt::Write as _;

    if owner.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return owner.into();
    }
    // Page types contain angle brackets. Escape punctuation (including
    // the escape character) in the disk spelling without changing the type.
    let mut component = String::new();
    for byte in owner.bytes() {
        if byte.is_ascii_alphanumeric() {
            component.push(char::from(byte));
        } else {
            write!(component, "%{byte:02x}").expect("write to string");
        }
    }
    component.into()
}

#[cfg(test)]
#[test]
fn windows_object_components_preserve_types_without_reserved_characters() {
    assert_eq!(windows_owner_component("Blob"), "Blob");
    assert_eq!(windows_owner_component("Page<Metric>"), "Page%3cMetric%3e");
    assert_eq!(windows_owner_component("Page<Entry>"), "Page%3cEntry%3e");
    assert_eq!(
        windows_owner_component("Page%3cMetric%3e"),
        "Page%253cMetric%253e"
    );
}

/// Both published proof kinds have a scope on every platform; the Windows
/// chain/item-proof owner publishes ItemDispute objects too.
#[cfg(test)]
#[test]
fn proof_scopes_cover_both_published_proof_kinds() {
    let genesis = [3; 32];
    let balance = proof_scope(BALANCE_PROOF, "operator", genesis).unwrap();
    let dispute = proof_scope(ITEM_DISPUTE, "operator", genesis).unwrap();
    assert_ne!(balance, dispute);
    assert_ne!(
        dispute,
        proof_scope(ITEM_DISPUTE, "other", genesis).unwrap()
    );
    assert_eq!(
        proof_scope("Blob", "operator", genesis),
        Err(Code::Internal)
    );
}

fn storage_error(error: io::Error) -> Code {
    #[cfg(windows)]
    match error.kind() {
        io::ErrorKind::Unsupported => return Code::Unavailable,
        io::ErrorKind::WouldBlock => return Code::Busy,
        _ => {}
    }
    Failure::input_io(error).request_code()
}

#[cfg(all(test, unix))]
pub(super) mod tests;
#[cfg(all(test, windows))]
#[path = "objects/windows_tests.rs"]
mod tests;

#[cfg(all(test, unix))]
mod pilot_stage_disk {
    use std::{cell::Cell, fs, os::unix::fs::symlink, path::Path};

    use nacre_codec::{BoundedString, Decode, Network};
    use nacre_exam::{Blob, Catalog, CatalogPins, Error, ObjectKind, Source, StagedObject};
    use nacre_order::node::Coordinator;
    use nacre_rules::{Genesis, ParameterTable};

    use super::{tests::ReadFailure, *};
    use crate::local::roots::tests::TestTree;

    // The flat inventory layout. Use decimal 11 kind numbers, a hyphen, and
    // 64 lowercase digest digits, with no extension.
    // Each file contains the complete encoded object.
    fn write_copy(dir: &Path, key: ObjectKey, raw: &[u8]) {
        fs::write(dir.join(DiskCatalog::relative_path(key)), raw).unwrap();
    }

    fn blob_wire() -> Vec<u8> {
        Blob {
            data: nacre_codec::BoundedBytes::new(b"test bytes".to_vec()).unwrap(),
        }
        .encode_to_vec()
    }

    struct ReadBudget {
        remaining: usize,
        charges: Vec<usize>,
    }

    impl ReadBudget {
        fn new(remaining: usize) -> Self {
            Self {
                remaining,
                charges: Vec::new(),
            }
        }
    }

    impl CatalogReadBudget for ReadBudget {
        fn limit(&mut self, max_bytes: usize) -> nacre_exam::Result<usize> {
            Ok(self.remaining.min(max_bytes))
        }

        fn charge(&mut self, bytes: usize) -> nacre_exam::Result<()> {
            self.remaining = self
                .remaining
                .checked_sub(bytes)
                .ok_or_else(|| self.exhausted())?;
            self.charges.push(bytes);
            Ok(())
        }

        fn exhausted(&mut self) -> Error {
            Error::Storage("test read budget exhausted".into())
        }

        fn settle(&mut self, reserved: usize, consumed: usize) {
            self.remaining += reserved - consumed;
            assert_eq!(self.charges.pop(), Some(reserved));
            if consumed != 0 {
                self.charges.push(consumed);
            }
        }
    }

    #[test]
    fn reopens_blob_and_source_by_typed_id() {
        let tree = TestTree::new();
        let blob = blob_wire();
        let blob_key = ObjectKey::from_wire(ObjectKind::Blob, &blob);
        let source = Source {
            corpus: BoundedString::new("test".into()).unwrap(),
            uri: BoundedString::new("urn:test:blob".into()).unwrap(),
            revision: BoundedString::new("1".into()).unwrap(),
            license: BoundedString::new("Apache-2.0".into()).unwrap(),
            license_uri: BoundedString::new("urn:test:license".into()).unwrap(),
            notices: blob_key.id,
            provenance: blob_key.id,
            original: blob_key.id,
            transform: BoundedString::new("identity".into()).unwrap(),
        }
        .encode_to_vec();
        let source_key = ObjectKey::from_wire(ObjectKind::Source, &source);
        assert_eq!(
            DiskCatalog::relative_path(ObjectKey::new(ObjectKind::Blob, [0xab; 32])),
            format!("24-{}", "ab".repeat(32))
        );
        assert!(DiskCatalog::relative_path(source_key).starts_with("25-"));
        let inventory = [(blob_key, blob), (source_key, source)];
        for (key, raw) in &inventory {
            write_copy(&tree.0, *key, raw);
        }
        for _ in 0..2 {
            let mut disk = DiskCatalog::new(Root::test_approved(&tree.0));
            for (key, raw) in &inventory {
                let fetched = disk.fetch(*key, raw.len()).unwrap().unwrap();
                assert_eq!(&fetched, raw);
                assert_eq!(ObjectKey::from_wire(key.kind, &fetched), *key);
            }
        }
    }

    #[test]
    fn checks_length_and_budget_before_reading() {
        let tree = TestTree::new();
        let raw = blob_wire();
        let key = ObjectKey::from_wire(ObjectKind::Blob, &raw);
        write_copy(&tree.0, key, &raw);
        let mut disk = DiskCatalog::new(Root::test_approved(&tree.0));
        let mut budget = ReadBudget::new(raw.len());
        assert_eq!(
            disk.fetch_metered(key, raw.len() + 1, &mut budget).unwrap(),
            Some(raw.clone())
        );
        assert_eq!(budget.charges, [raw.len()]);
        assert_eq!(budget.remaining, 0);

        let mut budget = ReadBudget::new(raw.len() - 1);
        assert!(matches!(
            disk.fetch_metered(key, raw.len(), &mut budget),
            Err(Error::Storage(message)) if message == "test read budget exhausted"
        ));
        assert!(budget.charges.is_empty());
        let mut budget = ReadBudget::new(raw.len());
        assert!(matches!(
            disk.fetch_metered(key, raw.len() - 1, &mut budget),
            Err(Error::WrongCopy(actual)) if actual == key
        ));
        assert!(budget.charges.is_empty());
    }

    #[test]
    fn distinguishes_wrong_kind_truncation_replacement_and_absence() {
        let tree = TestTree::new();
        let raw = blob_wire();
        let key = ObjectKey::from_wire(ObjectKind::Blob, &raw);
        let wrong_kind = ObjectKey::new(ObjectKind::Source, key.id);
        write_copy(&tree.0, key, &raw);
        let mut disk = DiskCatalog::new(Root::test_approved(&tree.0));
        assert!(disk.stage_copy(wrong_kind).unwrap().is_none());
        write_copy(&tree.0, wrong_kind, &raw);
        assert!(matches!(
            disk.stage_copy(wrong_kind),
            Err(Error::WrongCopy(actual)) if actual == wrong_kind
        ));

        let limit = raw.len();
        let mut budget = ReadBudget::new(2 * limit);
        write_copy(&tree.0, key, &raw[..limit - 1]);
        assert!(matches!(
            disk.stage_copy_metered(key, limit, &mut budget),
            Err(Error::WrongCopy(actual)) if actual == key
        ));
        assert_eq!(budget.charges, [limit - 1]);

        let path = tree.0.join(DiskCatalog::relative_path(key));
        let replacement = tree.0.join("replacement");
        fs::write(&replacement, vec![0; limit]).unwrap();
        fs::rename(replacement, &path).unwrap();
        assert!(matches!(
            disk.stage_copy_metered(key, limit, &mut budget),
            Err(Error::WrongCopy(actual)) if actual == key
        ));
        assert_eq!(budget.charges, [limit - 1, limit]);
        fs::remove_file(path).unwrap();
        assert!(
            disk.fetch_metered(key, limit, &mut budget)
                .unwrap()
                .is_none()
        );
        assert_eq!(budget.charges, [limit - 1, limit]);
    }

    #[test]
    fn rejects_a_path_outside_the_approved_root() {
        let tree = TestTree::new();
        let outside = TestTree::new();
        let raw = blob_wire();
        let key = ObjectKey::from_wire(ObjectKind::Blob, &raw);
        write_copy(&outside.0, key, &raw);
        let path = DiskCatalog::relative_path(key);
        symlink(outside.0.join(&path), tree.0.join(path)).unwrap();
        let mut disk = DiskCatalog::new(Root::test_approved(&tree.0));
        let mut budget = ReadBudget::new(raw.len());
        assert!(matches!(
            disk.open_metered(key, raw.len(), &mut budget),
            Err(Error::Text(nacre_text::Error::Io(error)))
                if error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error())
        ));
        assert!(budget.charges.is_empty());
    }

    #[test]
    fn settles_stream_reservations_on_drop() {
        let tree = TestTree::new();
        let raw = blob_wire();
        let key = ObjectKey::from_wire(ObjectKind::Blob, &raw);
        write_copy(&tree.0, key, &raw);
        let mut disk = DiskCatalog::new(Root::test_approved(&tree.0));
        let mut budget = ReadBudget::new(raw.len());

        drop(
            disk.open_metered(key, raw.len(), &mut budget)
                .unwrap()
                .unwrap(),
        );
        assert_eq!(budget.remaining, raw.len());
        assert!(budget.charges.is_empty());

        let mut stream = disk
            .open_metered(key, raw.len(), &mut budget)
            .unwrap()
            .unwrap();
        stream.reader.read_exact(&mut [0]).unwrap();
        drop(stream);
        assert_eq!(budget.charges, [1]);
        assert_eq!(budget.remaining, raw.len() - 1);

        let mut budget = ReadBudget::new(raw.len());
        let mut stream = disk
            .open_metered(key, raw.len(), &mut budget)
            .unwrap()
            .unwrap();
        assert_eq!(stream.length, raw.len());
        write_copy(&tree.0, key, &raw[..2]);
        let mut consumed = Vec::new();
        stream.reader.read_to_end(&mut consumed).unwrap();
        drop(stream);
        assert_eq!(consumed, raw[..2]);
        assert_eq!(budget.charges, [2]);
        assert_eq!(budget.remaining, raw.len() - 2);

        write_copy(&tree.0, key, &raw);
        assert!(matches!(
            disk.open_metered(key, raw.len(), &mut budget),
            Err(Error::Storage(_))
        ));
        assert_eq!(budget.charges, [2]);

        let mut budget = ReadBudget::new(raw.len());
        let mut stream = disk
            .open_metered(key, raw.len(), &mut budget)
            .unwrap()
            .unwrap();
        write_copy(&tree.0, key, &[raw.as_slice(), &[0]].concat());
        let error = stream.reader.read_to_end(&mut Vec::new()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        drop(stream);
        assert_eq!(budget.charges, [raw.len()]);
        assert_eq!(budget.remaining, 0);
    }

    #[test]
    fn stages_oversized_copies_with_a_separate_transport_limit() {
        let tree = TestTree::new();
        let owner_max = ObjectKind::Source.max_bytes();
        let raw = vec![0; owner_max + 1];
        let key = ObjectKey::from_wire(ObjectKind::Source, &raw);
        write_copy(&tree.0, key, &raw);
        let mut disk = DiskCatalog::new(Root::test_approved(&tree.0));
        let mut budget = ReadBudget::new(raw.len());
        assert!(matches!(
            disk.stage_copy_metered(key, owner_max, &mut budget),
            Err(Error::Storage(message)) if message == "local staging copy capacity"
        ));
        assert!(matches!(
            disk.fetch_metered(key, raw.len(), &mut budget),
            Err(Error::WrongCopy(actual)) if actual == key
        ));
        assert!(budget.charges.is_empty());
        let copy = disk
            .stage_copy_metered(key, raw.len(), &mut budget)
            .unwrap()
            .unwrap();
        assert_eq!(copy.length(key).unwrap(), raw.len() as u64);
        assert!(copy.raw().is_none());
        assert_eq!(budget.charges, [raw.len()]);

        let mut budget = ReadBudget::new(raw.len());
        let CatalogStream { length, reader } = disk
            .open_metered(key, raw.len(), &mut budget)
            .unwrap()
            .unwrap();
        let copy = CatalogCopy::verify_overlength(key, length as u64, reader).unwrap();
        assert_eq!(copy.length(key).unwrap(), raw.len() as u64);
        assert_eq!(budget.charges, [raw.len()]);
        assert!(matches!(
            disk.open_metered(key, raw.len(), &mut budget),
            Err(Error::Storage(message)) if message == "test read budget exhausted"
        ));

        let mut failed = (&raw[..2]).chain(ReadFailure(rustix::io::Errno::IO));
        assert!(matches!(
            verify_catalog_overlength(key, raw.len() as u64, &mut failed),
            Err(Error::Text(nacre_text::Error::Io(error)))
                if error.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error())
        ));
    }

    struct ObservedDisk<'a> {
        source: DiskCatalog,
        fetches: &'a Cell<usize>,
        admits: &'a mut Vec<StagedObject>,
    }

    impl CatalogSource for ObservedDisk<'_> {
        fn fetch(
            &mut self,
            key: ObjectKey,
            max_bytes: usize,
        ) -> nacre_exam::Result<Option<Vec<u8>>> {
            self.fetches.set(self.fetches.get() + 1);
            self.source.fetch(key, max_bytes)
        }

        fn fetch_metered(
            &mut self,
            key: ObjectKey,
            max_bytes: usize,
            budget: &mut dyn CatalogReadBudget,
        ) -> nacre_exam::Result<Option<Vec<u8>>> {
            self.fetches.set(self.fetches.get() + 1);
            self.source.fetch_metered(key, max_bytes, budget)
        }

        fn admit(&mut self, object: StagedObject) -> nacre_exam::Result<()> {
            self.admits.push(object);
            Ok(())
        }
    }

    #[test]
    fn catalog_authenticates_and_admits_before_decoding() {
        let tree = TestTree::new();
        let malformed = [0; 8];
        let key = ObjectKey::from_wire(ObjectKind::Suites, &malformed);
        let pins = CatalogPins {
            suites: key.id,
            pool: [0; 32],
            tokenizer: nacre_text::TOKENIZER_ID,
        };
        let zero = Manifest::genesis(nacre_model::Profile::NacreTiny)
            .unwrap()
            .model_hash();
        let stage = |disk: &mut ObservedDisk<'_>| {
            Catalog::stage_fixture(pins, Network::from_id(4).unwrap(), zero, disk)
        };
        let mut admits = Vec::new();
        let fetches = Cell::new(0);
        let mut disk = ObservedDisk {
            source: DiskCatalog::new(Root::test_approved(&tree.0)),
            fetches: &fetches,
            admits: &mut admits,
        };
        assert!(matches!(stage(&mut disk), Err(Error::Missing(actual)) if actual == key));
        write_copy(&tree.0, key, &[0; 7]);
        assert!(matches!(stage(&mut disk), Err(Error::WrongCopy(actual)) if actual == key));
        assert!(disk.admits.is_empty());
        write_copy(&tree.0, key, &malformed);
        assert!(matches!(
            stage(&mut disk),
            Err(Error::Codec(nacre_codec::Error::UnsupportedVersion {
                expected: 2,
                actual: 0
            }))
        ));
        assert_eq!(
            admits,
            [StagedObject {
                key,
                bytes: malformed.len() as u64,
                parts: 1
            }]
        );
    }

    #[test]
    fn archive_cache_hits_admit_each_object() {
        let publisher = TestTree::new();
        let archive = TestTree::new();
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let fixture = nacre_replay::fixture_genesis_objects(repo).unwrap();
        let kinds = [
            ObjectKind::Blob,
            ObjectKind::Source,
            ObjectKind::Document,
            ObjectKind::Problem,
            ObjectKind::Shard,
            ObjectKind::Suites,
            ObjectKind::Pool,
        ];
        let mut inventory = Vec::new();
        for record in fixture.records() {
            if let Some(kind) = kinds.iter().find(|kind| kind.name() == record.kind()) {
                let key = ObjectKey::new(*kind, record.id());
                write_copy(&publisher.0, key, record.wire());
                inventory.push(StagedObject {
                    key,
                    bytes: record.wire().len() as u64,
                    parts: (record.wire().len() as u64).div_ceil(u64::from(PART_BYTES)),
                });
            }
        }
        let genesis = Genesis::decode_exact(
            fixture
                .records()
                .find(|record| record.kind() == "Genesis")
                .unwrap()
                .wire(),
        )
        .unwrap();
        let table = ParameterTable::decode_exact(
            fixture
                .records()
                .find(|record| record.kind() == "ParameterTable")
                .unwrap()
                .wire(),
        )
        .unwrap();
        let open = |admits: &mut Vec<StagedObject>, fetches: &Cell<usize>| {
            let disk = ObservedDisk {
                source: DiskCatalog::new(Root::test_approved(&publisher.0)),
                fetches,
                admits,
            };
            Coordinator::fixture(&archive.0, &genesis, &table, disk, vec![])
                .unwrap()
                .tip()
                .release
        };
        let preview = TestTree::new();
        let disk = DiskCatalog::new(Root::test_approved(&publisher.0));
        let node = Coordinator::fixture(&preview.0, &genesis, &table, disk, vec![]).unwrap();
        let parent = node
            .read(nacre_order::node::Select::Head)
            .unwrap()
            .snapshot();
        let time = genesis.time_ms + 1;
        node.prepare_empty_block(parent, [0; 32], time).unwrap();
        // Empty scored intake returns before proof validation, while still
        // compiling the publisher call on Coordinator<DiskCatalog, _>.
        let mut wire = vec![1, 0, 1];
        wire.extend([0; 32]);
        let proof = nacre_order::TrialProof {
            anchor: [0; 32],
            start: 0,
            trial: 0,
            draw_height: 0,
            draw_block: [0; 32],
            seed: [0; 32],
            delay: nacre_order::DelayProof::decode_exact(&wire).unwrap(),
        };
        assert!(
            node.prepare_scored_block(parent, [0; 32], time, &proof, &[], &Default::default())
                .unwrap()
                .is_none()
        );
        drop(node);

        let mut first = Vec::new();
        let fetches = Cell::new(0);
        let first_release = open(&mut first, &fetches);
        assert_eq!(fetches.get(), inventory.len());
        let mut cached = Vec::new();
        fetches.set(0);
        assert_eq!(open(&mut cached, &fetches), first_release);
        assert_eq!(fetches.get(), 0);
        assert_eq!(cached, first);
        let by_key = |object: &StagedObject| object.key;
        first.sort_unstable_by_key(by_key);
        inventory.sort_unstable_by_key(by_key);
        assert_eq!(first, inventory);
    }
}
