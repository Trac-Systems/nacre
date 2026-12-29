use super::*;

const MAGIC: &[u8; 8] = b"NACRINV1";
const INDEX_MAGIC: &[u8; 8] = b"NACRIDX1";
pub(super) const INDEX_HEADER_BYTES: u64 = 8 + 32;
pub(super) const ROW_BYTES: u64 = 8 + 1 + 8 + 32;
const END_CONTENT_BYTES: usize = 8 + 32 + 8;
pub(super) const END_BYTES: u64 = END_CONTENT_BYTES as u64 + 32;
pub(super) const INDEX: &str = "commit-index";
#[cfg(not(windows))]
pub(super) const INDEX_PENDING: &str = "commit-index-pending";
const PRIOR_PREFIX: &str = "commit-index-prior-";
#[cfg(not(windows))]
const PRIOR_PENDING: &str = "commit-index-prior-pending";
pub(super) const END: &str = "committed-end";
#[cfg(not(windows))]
pub(super) const END_PENDING: &str = "committed-end-pending";
pub(super) const END_PREVIOUS: &str = "committed-end-previous";

#[derive(Clone, Copy)]
pub(super) struct Inventory {
    binding: Hash,
    pub last: u64,
}

pub(super) fn binding(identity: &[u8]) -> Hash {
    let mut digest = Hasher::new(HashContext::ApiObject);
    digest.update(b"NacreLocalChainInventory");
    digest.update(identity);
    digest.finalize()
}

impl Inventory {
    pub fn new(binding: Hash, last: u64) -> Self {
        Self { binding, last }
    }

    pub fn open(dir: &Path, binding: Hash) -> Result<Option<Self>> {
        Self::open_counted(dir, binding, &mut None, &mut 0)
    }

    /// As `open`. Windows verification reads are charged to `reads` and
    /// added to `counted`; Unix reads nothing besides the end itself.
    pub fn open_counted(
        dir: &Path,
        binding: Hash,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
        counted: &mut u64,
    ) -> Result<Option<Self>> {
        // Windows: `committed-end` is published through its redo journal on
        // the pinned directory and read through the verified entry.
        #[cfg(windows)]
        {
            let Some(mut file) =
                windows::open_inventory_file(dir, END, |size| size == END_BYTES, reads, counted)?
            else {
                return Ok(None);
            };
            let mut bytes = [0; END_BYTES as usize];
            file.read_exact(&mut bytes).map_err(commit_error)?;
            Self::decode_end(bytes, binding).map(Some)
        }
        #[cfg(not(windows))]
        {
            let _ = (reads, counted);
            let path = dir.join(END);
            match fs::symlink_metadata(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(commit_error(error)),
                Ok(_) => Self::read_end(&path, binding).map(Some),
            }
        }
    }

    #[cfg(not(windows))]
    pub fn read_end(path: &Path, binding: Hash) -> Result<Self> {
        if record_size(path)? != END_BYTES {
            return Err(Failure::Pending);
        }
        let mut bytes = [0; END_BYTES as usize];
        File::open(path)
            .and_then(|mut file| file.read_exact(&mut bytes))
            .map_err(commit_error)?;
        Self::decode_end(bytes, binding)
    }

    fn decode_end(bytes: [u8; END_BYTES as usize], binding: Hash) -> Result<Self> {
        if &bytes[..8] != MAGIC
            || bytes[8..40] != binding
            || bytes[END_CONTENT_BYTES..] != end_fingerprint(&bytes[..END_CONTENT_BYTES])
        {
            return Err(Failure::Pending);
        }
        let last = u64::from_le_bytes(
            bytes[40..END_CONTENT_BYTES]
                .try_into()
                .expect("commit end width"),
        );
        Self::index_end(last)?;
        Ok(Self { binding, last })
    }

    pub fn end_bytes(self) -> [u8; END_BYTES as usize] {
        let mut bytes = [0; END_BYTES as usize];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8..40].copy_from_slice(&self.binding);
        bytes[40..END_CONTENT_BYTES].copy_from_slice(&self.last.to_le_bytes());
        let fingerprint = end_fingerprint(&bytes[..END_CONTENT_BYTES]);
        bytes[END_CONTENT_BYTES..].copy_from_slice(&fingerprint);
        bytes
    }

    pub fn index_end(last: u64) -> Result<u64> {
        last.checked_mul(ROW_BYTES)
            .and_then(|bytes| bytes.checked_add(INDEX_HEADER_BYTES))
            .ok_or(Failure::Pending)
    }

    pub fn write_header(self, mut index: impl Write) -> Result<()> {
        index
            .write_all(INDEX_MAGIC)
            .and_then(|_| index.write_all(&self.binding))
            .map_err(commit_error)
    }

    pub fn open_index(self, dir: &Path) -> Result<ReadFile> {
        self.open_index_counted(dir, &mut None, &mut 0)
    }

    /// As `open_index`, metering Windows verification reads like
    /// `open_counted`.
    pub fn open_index_counted(
        self,
        dir: &Path,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
        counted: &mut u64,
    ) -> Result<ReadFile> {
        #[cfg(windows)]
        {
            let index =
                windows::open_inventory_file(dir, INDEX, windows::index_fits, reads, counted)?
                    .ok_or(Failure::Pending)?;
            self.check_index_header(index)
        }
        #[cfg(not(windows))]
        {
            let _ = (reads, counted);
            match self.open_index_file(dir.join(INDEX)) {
                Ok(index) => Ok(index),
                Err(error) => self.pending_install(dir)?.ok_or(error),
            }
        }
    }

    /// Unix: an end renamed in before its index left the temporary name.
    /// Windows publishes the index through its redo journal before the end,
    /// so no such state exists there.
    #[cfg(not(windows))]
    pub fn pending_install(self, dir: &Path) -> Result<Option<ReadFile>> {
        match fs::symlink_metadata(dir.join(INDEX)) {
            Ok(_) => return Ok(None),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(commit_error(error)),
        }
        let pending = self.open_index_file(dir.join(INDEX_PENDING))?;
        if pending.metadata()?.len() != Self::index_end(self.last)? {
            return Err(Failure::Pending);
        }
        Ok(Some(pending))
    }

    #[cfg(not(windows))]
    fn open_index_file(self, path: PathBuf) -> Result<File> {
        record_size(&path)?;
        let file = File::open(path).map_err(commit_error)?;
        self.check_index_header(file)
    }

    fn check_index_header(self, mut file: ReadFile) -> Result<ReadFile> {
        let mut raw = [0; INDEX_HEADER_BYTES as usize];
        file.read_exact(&mut raw).map_err(commit_error)?;
        if &raw[..8] != INDEX_MAGIC || raw[8..] != self.binding {
            return Err(Failure::Pending);
        }
        Ok(file)
    }

    pub fn prior_row(
        self,
        dir: &Path,
        number: u64,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Option<InputLocation>> {
        #[cfg(windows)]
        let file = windows::open_inventory_file(
            dir,
            &Self::prior_name(number),
            |size| size == INDEX_HEADER_BYTES + ROW_BYTES,
            reads,
            &mut 0,
        )?;
        #[cfg(not(windows))]
        let file = {
            let path = dir.join(Self::prior_name(number));
            match fs::symlink_metadata(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(commit_error(error)),
                Ok(_) => {
                    if record_size(&path)? != INDEX_HEADER_BYTES + ROW_BYTES {
                        return Err(Failure::Pending);
                    }
                    Some(File::open(path).map_err(commit_error)?)
                }
            }
        };
        let Some(file) = file else {
            return Ok(None);
        };
        charge_read(reads, INDEX_HEADER_BYTES + ROW_BYTES)?;
        let mut file = self.check_index_header(file)?;
        let mut raw = [0; ROW_BYTES as usize];
        file.read_exact(&mut raw).map_err(commit_error)?;
        Self::decode_row(raw, number, false).map(Some)
    }

    // Only the explicit trusted-backup repair path can establish these rows.
    // The converter's tentative index is never a source of prior evidence.
    pub fn remember_prior(self, dir: &Path, record: InputLocation) -> Result<()> {
        #[cfg(windows)]
        {
            let mut bytes = Vec::with_capacity((INDEX_HEADER_BYTES + ROW_BYTES) as usize);
            self.write_header(&mut bytes)?;
            bytes.extend_from_slice(&Self::row_bytes(record));
            let directory = windows::chain_directory(dir).map_err(commit_error)?;
            windows::replace_bytes(
                &directory,
                &windows::Name::text(&Self::prior_name(record.number))?,
                &bytes,
                |size| size == INDEX_HEADER_BYTES + ROW_BYTES,
                &mut |_| Ok(()),
            )
            .map_err(windows::inventory_error)
        }
        #[cfg(not(windows))]
        {
            let pending = dir.join(PRIOR_PENDING);
            let mut index = File::create(&pending).map_err(commit_error)?;
            self.write_header(&mut index)?;
            index
                .write_all(&Self::row_bytes(record))
                .map_err(commit_error)?;
            index.sync_all().map_err(commit_error)?;
            fs::rename(pending, dir.join(Self::prior_name(record.number))).map_err(commit_error)?;
            sync_directory(dir)
        }
    }

    pub(super) fn prior_name(number: u64) -> String {
        format!("{PRIOR_PREFIX}{number:020}")
    }

    pub fn row(index: impl Read + Seek, number: u64, sealed: bool) -> Result<InputLocation> {
        Self::decode_row(Self::read_row(index, number)?, number, sealed)
    }

    fn read_row(mut index: impl Read + Seek, number: u64) -> Result<[u8; ROW_BYTES as usize]> {
        let offset = Self::index_end(number.checked_sub(1).ok_or(Failure::Pending)?)?;
        index.seek(SeekFrom::Start(offset)).map_err(commit_error)?;
        let mut raw = [0; ROW_BYTES as usize];
        index.read_exact(&mut raw).map_err(commit_error)?;
        Ok(raw)
    }

    fn decode_row(
        raw: [u8; ROW_BYTES as usize],
        number: u64,
        sealed: bool,
    ) -> Result<InputLocation> {
        let slot = u64::from_le_bytes(raw[..8].try_into().expect("inventory slot width"));
        let kind = raw[8];
        let bytes = u64::from_le_bytes(raw[9..17].try_into().expect("inventory length width"));
        if number != slot
            || !(1..=super::RECOVERY).contains(&kind)
            || record_content_bytes(bytes, sealed)? == 0
        {
            return Err(Failure::Pending);
        }
        Ok(InputLocation {
            number,
            kind,
            bytes,
            sealed,
            digest: raw[17..].try_into().expect("inventory fingerprint width"),
            body_bytes: 0,
            payload_count: 0,
        })
    }

    pub fn write_row(mut index: impl Write + Seek, record: InputLocation) -> Result<()> {
        let offset = Self::index_end(record.number.checked_sub(1).ok_or(Failure::Pending)?)?;
        index.seek(SeekFrom::Start(offset)).map_err(commit_error)?;
        index
            .write_all(&Self::row_bytes(record))
            .map_err(commit_error)
    }

    pub fn row_bytes(record: InputLocation) -> [u8; ROW_BYTES as usize] {
        let mut raw = [0; ROW_BYTES as usize];
        raw[..8].copy_from_slice(&record.number.to_le_bytes());
        raw[8] = record.kind;
        raw[9..17].copy_from_slice(&record.bytes.to_le_bytes());
        raw[17..].copy_from_slice(&record.digest);
        raw
    }

    pub fn at(self, last: u64) -> Self {
        Self { last, ..self }
    }
}

/// The slot of a `commit-index-prior-<slot>` name.
pub(super) fn prior_number(name: &str) -> Option<u64> {
    name.strip_prefix(PRIOR_PREFIX).and_then(slot_number)
}

fn end_fingerprint(content: &[u8]) -> Hash {
    let mut digest = Hasher::new(HashContext::ApiObject);
    digest.update(b"NacreLocalChainEnd");
    digest.update(content);
    digest.finalize()
}
