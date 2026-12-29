use std::io::{self, BufReader, Seek};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::{Entry, Error, Live, Receipt, Result, Run, Status, Update};
use crate::local::{
    agent::{
        HashReader, digest, hex, identifier,
        storage::{self, FileExt},
    },
    private,
    roots::Root,
};

const LEDGER: &str = "openmayhem-ledger-v1";
const IMPORT: &str = "openmayhem-ledger-import-v1";
const LIVE: &str = "openmayhem-scheduler-v2.json";
const NEXT: &str = "openmayhem-scheduler-next-v2.json";
const STAGED: &str = "openmayhem-scheduler-staged-v2.json";
const IMPORT_SOURCE: &str = "source.json";
const LIVE_DIGEST: &str = "live-digest";
const LEGACY: &str = "openmayhem-scheduler-v1.json";
const HEAD: &str = "head.json";
const SEGMENT_STEPS: usize = 128;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Segment {
    first: usize,
    previous: Option<[u8; 32]>,
    pub(super) steps: Vec<Option<Receipt>>,
}

impl Segment {
    pub(super) fn append(run: &mut Run, steps: Vec<Option<Receipt>>) -> Result<Self> {
        let segment = Self {
            first: run.steps,
            previous: run.tail,
            steps,
        };
        run.steps = run
            .steps
            .checked_add(segment.steps.len())
            .ok_or(Error::Storage)?;
        run.tail = Some(digest(&encode(&segment)?));
        Ok(segment)
    }

    pub(super) fn before(&self, run: &mut Run) {
        run.steps = self.first;
        run.tail = self.previous;
    }

    fn name(&self) -> String {
        segment_name(self.first)
    }
}

fn segment_name(step: usize) -> String {
    format!("{step:016x}.json")
}

fn read<T: DeserializeOwned>(root: &Root, name: &str) -> Result<Option<T>> {
    match private::open(root, name) {
        Ok(file) => serde_json::from_reader(BufReader::new(file))
            .map(Some)
            .map_err(|_| Error::Storage),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Error::Storage)
}

fn ledger(config: &Root, create: bool) -> Result<Option<Root>> {
    let dir = if create {
        storage::create_private_dir(config, LEDGER)
    } else {
        config.open_dir(LEDGER)
    };
    match dir {
        Ok(dir) => {
            private::check_private_dir(&dir)?;
            Ok(Some(dir))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound && !create => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn run_dir(config: &Root, id: &str) -> Result<Option<Root>> {
    let Some(ledger) = ledger(config, false)? else {
        return Ok(None);
    };
    match ledger.open_dir(&hex(&digest(id.as_bytes()))) {
        Ok(dir) => {
            private::check_private_dir(&dir)?;
            Ok(Some(dir))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn entry(config: &Root, id: &str) -> Result<Option<Entry>> {
    let Some(dir) = run_dir(config, id)? else {
        return Ok(None);
    };
    let entry = read(&dir, HEAD)?.ok_or(Error::Storage)?;
    if let Entry::Model(run) = &entry {
        match private::open(&dir, &segment_name(run.steps)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => return Err(Error::Storage),
        }
    }
    Ok(Some(entry))
}

pub(super) fn receipts(
    config: &Root,
    id: &str,
    run: &Run,
    mut visit: impl FnMut(Option<Receipt>) -> Result<()>,
) -> Result<()> {
    let dir = run_dir(config, id)?.ok_or(Error::Storage)?;
    let mut previous = None;
    let mut first = 0usize;
    while first < run.steps {
        let bytes = private::read(&dir, &segment_name(first), (SEGMENT_STEPS * 1024) as u64)?;
        let segment: Segment = serde_json::from_slice(&bytes).map_err(|_| Error::Storage)?;
        if segment.first != first
            || segment.previous != previous
            || !(1..=SEGMENT_STEPS.min(run.steps - first)).contains(&segment.steps.len())
        {
            return Err(Error::Storage);
        }
        previous = Some(digest(&bytes));
        first += segment.steps.len();
        for receipt in segment.steps {
            visit(receipt)?;
        }
    }
    if previous != run.tail {
        return Err(Error::Storage);
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Transaction {
    live: Live,
    updates: std::collections::BTreeMap<String, Update>,
    #[serde(default)]
    importing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent: Option<Parent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    import_source: Option<[u8; 32]>,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
enum Parent {
    Empty,
    Live([u8; 32]),
}

impl Transaction {
    fn new(
        config: &Root,
        live: Live,
        updates: std::collections::BTreeMap<String, Update>,
        importing: bool,
    ) -> Result<Self> {
        Ok(Self {
            live,
            updates,
            importing,
            parent: Some(current_parent(config)?),
            import_source: None,
        })
    }

    fn revision(&self) -> Result<[u8; 32]> {
        // Include the predecessor and every update, including transactions
        // whose effects are confined to the archive.
        Ok(digest(&encode(self)?))
    }

    fn snapshot(&self) -> Result<Live> {
        let mut live = self.live.clone();
        live.revision = None;
        live.ledger_revision = Some(self.revision()?);
        Ok(live)
    }

    fn extends_live(&self, live: Option<&Live>) -> Result<bool> {
        Ok(match self.parent {
            Some(parent) => parent == parent_of(live)?,
            // A journal without a parent predates both live revision fields.
            None => {
                live.is_none_or(|live| live.revision.is_none() && live.ledger_revision.is_none())
            }
        })
    }
}

fn current_parent(config: &Root) -> Result<Parent> {
    parent_of(read::<Live>(config, LIVE)?.as_ref())
}

fn parent_of(live: Option<&Live>) -> Result<Parent> {
    let Some(live) = live else {
        return Ok(Parent::Empty);
    };
    Ok(Parent::Live(match live.ledger_revision.or(live.revision) {
        Some(revision) => revision,
        None => digest(&encode(live)?),
    }))
}

fn ledger_digest(dir: Option<&Root>) -> Result<Option<[u8; 32]>> {
    let Some(dir) = dir else {
        return Ok(None);
    };
    match private::read(dir, LIVE_DIGEST, 32) {
        Ok(bytes) => Ok(Some(bytes.try_into().map_err(|_| Error::Storage)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn live_digest(live: Option<&Live>) -> Result<Option<[u8; 32]>> {
    live.filter(|live| live.ledger_revision.is_some())
        .map(|live| Ok(digest(&encode(live)?)))
        .transpose()
}

fn verify_live(config: &Root, live: Option<&Live>) -> Result<()> {
    let ledger = ledger(config, false)?;
    if live.is_some() != ledger.is_some() || live_digest(live)? != ledger_digest(ledger.as_ref())? {
        return Err(Error::Storage);
    }
    Ok(())
}

pub(super) fn load(config: &Root) -> Result<Live> {
    recover(config)?;
    let live = read::<Live>(config, LIVE)?;
    verify_live(config, live.as_ref())?;
    if let Some(mut live) = live {
        // Only the archive uses the revisions. The scheduler modifies the live fields.
        live.revision = None;
        live.ledger_revision = None;
        return Ok(live);
    }
    migrate(config)
}

fn recover(config: &Root) -> Result<()> {
    if let Some(transaction) = read::<Transaction>(config, NEXT)? {
        if outdated_import(config, &transaction)? {
            return remove_journal(config, NEXT);
        }
        return apply(config, &transaction);
    }
    let mut file = match private::open(config, STAGED) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let Some(transaction) = read_staged(&mut file)? else {
        drop(file);
        return remove_journal(config, STAGED);
    };
    if outdated_import(config, &transaction)? {
        drop(file);
        return remove_journal(config, STAGED);
    }
    let live = read::<Live>(config, LIVE)?;
    verify_live(config, live.as_ref())?;
    if !transaction.extends_live(live.as_ref())? {
        return Err(Error::Storage);
    }
    #[cfg(unix)]
    file.sync_all()?;
    #[cfg(windows)]
    storage::sync_stage(config, STAGED, file)?;
    promote_journal(config)?;
    apply(config, &transaction)
}

fn read_staged(file: &mut std::fs::File) -> Result<Option<Transaction>> {
    let len = file.metadata()?.len();
    let mut end = [0];
    if len != 0 {
        file.read_exact_at(&mut end, len - 1)?;
    }
    if end[0] != b'\n' {
        return Ok(None);
    }
    file.rewind()?;
    serde_json::from_reader(BufReader::new(file))
        .map(Some)
        .map_err(|_| Error::Storage)
}

pub(super) fn commit(
    config: &Root,
    live: Live,
    updates: std::collections::BTreeMap<String, Update>,
    reserve_space: bool,
) -> Result<()> {
    let transaction = Transaction::new(config, live, updates, false)?;
    let bytes = encode(&transaction)?;
    if reserve_space {
        Space::measure(config)?.reserve(
            &transaction.live,
            &transaction.updates,
            bytes.len() + 1,
        )?;
    }
    publish_journal(config, &bytes)?;
    apply(config, &transaction)
}

fn publish_journal(config: &Root, bytes: &[u8]) -> Result<()> {
    stage_journal(config, bytes)?;
    promote_journal(config)
}

fn stage_journal(config: &Root, bytes: &[u8]) -> Result<()> {
    let mut complete = bytes.to_vec();
    complete.push(b'\n');
    Ok(private::stage(config, STAGED, &complete)?)
}

fn promote_journal(config: &Root) -> Result<()> {
    storage::rename(config, STAGED, NEXT)?;
    Ok(storage::sync(config)?)
}

pub(in crate::local::agent) struct Space {
    bytes: u128,
    block: u128,
    inodes: Option<u128>,
    #[cfg(windows)]
    logical: u128,
}

impl Space {
    pub(super) fn measure(root: &Root) -> Result<Self> {
        #[cfg(test)]
        if let Some((bytes, block, inodes)) = TEST_SPACE.with(|space| space.get()) {
            return Ok(Self {
                bytes,
                block,
                inodes,
                #[cfg(windows)]
                logical: bytes,
            });
        }
        #[cfg(unix)]
        {
            let space = rustix::fs::fstatvfs(root.launcher_dir()).map_err(io::Error::from)?;
            let block = space.f_frsize.max(space.f_bsize).max(1);
            let fragment = if space.f_frsize == 0 {
                block
            } else {
                space.f_frsize
            };
            Ok(Self {
                bytes: u128::from(space.f_bavail) * u128::from(fragment),
                block: u128::from(block),
                inodes: (space.f_files != 0).then_some(u128::from(space.f_favail)),
            })
        }
        #[cfg(windows)]
        {
            let space = storage::disk(root)?;
            Ok(Self {
                bytes: u128::from(space.volume_free_bytes),
                block: u128::from(space.allocation_unit.get()),
                inodes: None,
                logical: u128::from(space.available_bytes),
            })
        }
    }

    pub(in crate::local::agent) fn charge_file(&mut self, len: usize) -> Result<()> {
        #[cfg(windows)]
        self.charge_logical(len as u128)?;
        self.charge(self.file(len) + self.block, 1)
    }

    pub(super) fn for_completions(mut self, live: &Live) -> Result<Self> {
        self.completions(live, Self::live_bytes(live)?)?;
        Ok(self)
    }

    pub(in crate::local::agent) fn charge_scratch_write(
        &mut self,
        file: &std::fs::File,
        offset: u64,
        len: usize,
    ) -> Result<()> {
        #[cfg(windows)]
        return self.charge_scratch_extents(file, [(offset, len)]);
        #[cfg(unix)]
        {
            let _ = file;
            if len == 0 {
                return Ok(());
            }
            let (start, end) = self.block_range(offset, len);
            self.charge((end - start + 1) * self.block, 0)
        }
    }

    pub(in crate::local::agent) fn charge_scratch_extents(
        &mut self,
        file: &std::fs::File,
        extents: impl IntoIterator<Item = (u64, usize)>,
    ) -> Result<()> {
        let spans = extents.into_iter().filter(|&(_, len)| len != 0);
        #[cfg(windows)]
        {
            use nacre_host::windows::offset::checked_end;

            // These are dense NTFS streams. A write beyond EOF can allocate the
            // gap. Charge the largest end once per stream, crediting its
            // existing allocation and quota usage independently.
            let evidence = storage::file_stamp(file)?;
            let end = spans
                .map(|(offset, len)| checked_end(offset, len as u64))
                .try_fold(evidence.length, |end, next| next.map(|next| end.max(next)))?;
            if end == evidence.length {
                return Ok(());
            }
            let bytes = u128::from(end);
            let physical = (bytes.div_ceil(self.block) * self.block)
                .saturating_sub(u128::from(evidence.allocated));
            self.charge(physical, 0)?;
            self.charge_logical(u128::from(end - evidence.length))
        }
        #[cfg(unix)]
        {
            let _ = file;
            let mut spans: Vec<_> = spans
                .map(|(offset, len)| self.block_range(offset, len))
                .collect();
            spans.sort_unstable();
            let mut end = 0;
            let mut blocks = 0;
            for (start, stop) in spans {
                if stop > end {
                    blocks += stop - start.max(end);
                    end = stop;
                }
            }
            self.charge((blocks + u128::from(blocks != 0)) * self.block, 0)
        }
    }

    #[cfg(unix)]
    fn block_range(&self, offset: u64, len: usize) -> (u128, u128) {
        let start = u128::from(offset);
        (
            start / self.block,
            (start + len as u128).div_ceil(self.block),
        )
    }

    #[cfg(windows)]
    fn charge_logical(&mut self, bytes: u128) -> Result<()> {
        self.logical = self.logical.checked_sub(bytes).ok_or(Error::Storage)?;
        Ok(())
    }

    // The replacement snapshot includes the ledger revision.
    fn live_bytes(live: &Live) -> Result<usize> {
        Ok(encode(live)?.len() + 160)
    }

    fn charge(&mut self, bytes: u128, inodes: u128) -> Result<()> {
        self.bytes = self.bytes.checked_sub(bytes).ok_or(Error::Storage)?;
        if let Some(available) = &mut self.inodes {
            *available = available.checked_sub(inodes).ok_or(Error::Storage)?;
        }
        Ok(())
    }

    pub(super) fn before_recipe(
        &mut self,
        live: &Live,
        updates: &std::collections::BTreeMap<String, Update>,
    ) -> Result<()> {
        let journal_bytes = encode(live)?.len() + encode(updates)?.len() + 384;
        if updates.is_empty() {
            self.completions(live, Self::live_bytes(live)?)
        } else {
            self.reserve(live, updates, journal_bytes)
        }
    }

    fn file(&self, len: usize) -> u128 {
        (len as u128).div_ceil(self.block) * self.block
    }

    fn reserve(
        &mut self,
        live: &Live,
        updates: &std::collections::BTreeMap<String, Update>,
        journal_bytes: usize,
    ) -> Result<()> {
        let live_bytes = Self::live_bytes(live)?;
        #[cfg(windows)]
        self.charge_logical(journal_bytes as u128 + live_bytes as u128)?;
        let mut bytes = self.file(journal_bytes) + self.file(live_bytes) + self.block;
        let mut inodes = 3;
        self.charge_file(32)?;
        for update in updates.values() {
            let head = encode(&update.entry)?.len();
            #[cfg(windows)]
            self.charge_logical(head as u128)?;
            bytes += self.file(head) + 2 * self.block;
            inodes += 2;
            for segment in &update.segments {
                let segment = encode(segment)?.len();
                #[cfg(windows)]
                self.charge_logical(segment as u128)?;
                bytes += self.file(segment) + self.block;
                inodes += 1;
            }
        }
        self.charge(bytes, inodes)?;
        self.completions(live, live_bytes)
    }

    fn completions(&mut self, live: &Live, live_bytes: usize) -> Result<()> {
        // Each live attempt can replace the live file, create one journal,
        // append one receipt segment, and replace its run head and live digest. Space for
        // directory entries and settlement metadata is charged at admission.
        let completion = self.file(live_bytes + 1024)
            + self.file(live_bytes + 4096)
            + self.file(1024)
            + self.file(2048)
            + self.file(32)
            + 5 * self.block;
        let active = live.active.len() as u128;
        #[cfg(windows)]
        self.charge_logical(active * (2 * live_bytes as u128 + 1024 + 4096 + 1024 + 2048 + 32))?;
        self.charge(active * completion, active * 5)
    }
}

#[cfg(test)]
type TestSpace = (u128, u128, Option<u128>);

#[cfg(test)]
thread_local! {
    pub(in super::super) static TEST_SPACE: std::cell::Cell<Option<TestSpace>> = const { std::cell::Cell::new(None) };
}

fn apply(config: &Root, transaction: &Transaction) -> Result<()> {
    let current = read::<Live>(config, LIVE)?;
    let ledger = ledger(config, false)?;
    let archived = ledger_digest(ledger.as_ref())?;
    let snapshot = transaction.snapshot()?;
    let expected = digest(&encode(&snapshot)?);
    if current.as_ref() == Some(&snapshot) {
        if archived != Some(expected) {
            return Err(Error::Storage);
        }
        storage::sync(config)?;
    } else {
        if current.is_some() && ledger.is_none() {
            return Err(Error::Storage);
        }
        // An older journal may have already published an unbound live file.
        let published = transaction.parent.is_some()
            && current.as_ref().is_some_and(|live| {
                live.ledger_revision.is_none() && live.revision == snapshot.ledger_revision
            });
        if !published && !transaction.extends_live(current.as_ref())? {
            return Err(Error::Storage);
        }
        if archived == Some(expected) {
            // The archive was written before the live file. Finish syncing it
            // if the interrupted write stopped just after renaming the digest.
            storage::sync(&ledger.ok_or(Error::Storage)?)?;
            storage::sync(config)?;
        } else {
            if archived != live_digest(current.as_ref())? {
                return Err(Error::Storage);
            }
            publish_archive(config, transaction, &expected)?;
        }
        publish_live(config, &snapshot)?;
    }
    remove_journal(config, NEXT)
}

fn remove_journal(config: &Root, name: &str) -> Result<()> {
    storage::remove_file(config, name)?;
    Ok(storage::sync(config)?)
}

fn publish_archive(config: &Root, transaction: &Transaction, live_digest: &[u8; 32]) -> Result<()> {
    if transaction.importing && ledger(config, false)?.is_none() {
        let staged = config.open_dir(IMPORT)?;
        private::check_private_dir(&staged)?;
        verify_import_source(&staged, transaction)?;
        #[cfg(unix)]
        storage::rename(config, IMPORT, LEDGER)?;
        #[cfg(windows)]
        {
            use nacre_host::windows::files::Name;

            let expected = staged.directory().identity();
            drop(staged);
            let dir = config.private_directory()?;
            dir.rename_matching_entry(&Name::text(IMPORT)?, &Name::text(LEDGER)?, expected)?;
        }
    }
    let ledger = ledger(config, true)?.ok_or(Error::Storage)?;
    if transaction.importing {
        verify_import_source(&ledger, transaction)?;
    }
    for (id, update) in &transaction.updates {
        let dir = storage::create_private_dir(&ledger, &hex(&digest(id.as_bytes())))?;
        apply_update(&dir, update)?;
    }
    storage::sync(&ledger)?;
    private::replace(&ledger, LIVE_DIGEST, live_digest)?;
    storage::sync(&ledger)?;
    storage::sync(config)?;
    Ok(())
}

fn publish_live(config: &Root, live: &Live) -> Result<()> {
    private::replace(config, LIVE, &encode(live)?)?;
    storage::sync(config)?;
    Ok(())
}

fn append(dir: &Root, segment: &Segment) -> Result<()> {
    let bytes = encode(segment)?;
    match private::read(dir, &segment.name(), (SEGMENT_STEPS * 1024) as u64) {
        Ok(prior) if prior == bytes => Ok(()),
        Ok(_) => Err(Error::Storage),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            private::replace(dir, &segment.name(), &bytes)?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

fn apply_update(dir: &Root, update: &Update) -> Result<()> {
    private::check_private_dir(dir)?;
    for segment in &update.segments {
        append(dir, segment)?;
    }
    storage::sync(dir)?;
    private::replace(dir, HEAD, &encode(&update.entry)?)?;
    storage::sync(dir)?;
    Ok(())
}

#[derive(Deserialize)]
struct Legacy {
    health: std::collections::BTreeMap<super::Lane, super::Health>,
    runs: std::collections::BTreeMap<String, LegacyRun>,
    scripts: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    reconciling_stop: bool,
}

#[derive(Deserialize)]
struct LegacyRun {
    role: super::Role,
    model: String,
    lane: super::Lane,
    receipts: Vec<Option<Receipt>>,
    pending: Option<super::Attempt>,
    sealed: bool,
}

fn legacy_file(config: &Root) -> Result<Option<std::fs::File>> {
    match private::open(config, LEGACY) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn legacy_digest(config: &Root) -> Result<Option<[u8; 32]>> {
    let Some(mut file) = legacy_file(config)? else {
        return Ok(None);
    };
    let mut hash = blake3::Hasher::new();
    io::copy(&mut file, &mut hash)?;
    Ok(Some(*hash.finalize().as_bytes()))
}

fn outdated_import(config: &Root, transaction: &Transaction) -> Result<bool> {
    if !transaction.importing || ledger(config, false)?.is_some() {
        return Ok(false);
    }
    if current_parent(config)? != Parent::Empty {
        return Err(Error::Storage);
    }
    Ok(transaction.import_source.is_none() || legacy_digest(config)? != transaction.import_source)
}

fn verify_import_source(dir: &Root, transaction: &Transaction) -> Result<()> {
    if let Some(source) = transaction.import_source
        && read(dir, IMPORT_SOURCE)? != Some(source)
    {
        return Err(Error::Storage);
    }
    Ok(())
}

#[cfg(unix)]
fn remove_import(config: &Root, name: &str, dir: Root, run_dirs: bool) -> Result<()> {
    use rustix::fs::{AtFlags, Dir, FileType, statat, unlinkat};

    private::check_private_dir(&dir)?;
    for item in Dir::read_from(dir.launcher_dir()).map_err(io::Error::from)? {
        let item = item.map_err(io::Error::from)?;
        let child = item.file_name().to_str().map_err(|_| Error::Storage)?;
        if matches!(child, "." | "..") {
            continue;
        }
        let stat = statat(dir.launcher_dir(), child, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(io::Error::from)?;
        if FileType::from_raw_mode(stat.st_mode) == FileType::Directory && run_dirs {
            remove_import(&dir, child, dir.open_dir(child)?, false)?;
        } else {
            unlinkat(dir.launcher_dir(), child, AtFlags::empty()).map_err(io::Error::from)?;
        }
    }
    storage::sync(&dir)?;
    unlinkat(config.launcher_dir(), name, AtFlags::REMOVEDIR).map_err(io::Error::from)?;
    Ok(storage::sync(config)?)
}

#[cfg(windows)]
fn remove_import(config: &Root, name: &str, dir: Root, run_dirs: bool) -> io::Result<()> {
    use nacre_host::windows::files::Name;

    let directory = dir.private_directory()?;
    let mut children = Vec::new();
    directory.entries(|entry| {
        if entry.reparse {
            return Err(io::ErrorKind::InvalidData.into());
        }
        children
            .try_reserve(1)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        children.push(entry);
        Ok(())
    })?;
    for entry in children {
        let text = entry.name.to_str().ok_or(io::ErrorKind::InvalidData)?;
        let name = Name::text(text)?;
        let evidence = directory
            .verify_name(&name, entry.identity)?
            .require_single_link()?;
        if evidence.directory {
            if !run_dirs {
                return Err(io::ErrorKind::InvalidData.into());
            }
            // The import contains one directory level for run heads.
            remove_import(&dir, text, dir.open_dir(text)?, false)?;
        } else {
            directory.remove_matching_entry(&name, evidence)?;
        }
    }
    storage::sync(&dir)?;
    let parent = config.private_directory()?;
    let name = Name::text(name)?;
    let evidence = parent.verify_name(&name, directory.identity())?;
    // Directory handles held open without delete sharing prevent removal.
    drop(directory);
    drop(dir);
    parent.remove_matching_entry(&name, evidence)?;
    storage::sync(config)
}

fn matching_import(config: &Root, source: [u8; 32]) -> Result<Option<Root>> {
    match config.open_dir(IMPORT) {
        Ok(dir) => {
            private::check_private_dir(&dir)?;
            if read(&dir, IMPORT_SOURCE)? == Some(source) {
                return Ok(Some(dir));
            }
            // No rows from an older or unmarked import may survive a restart.
            remove_import(config, IMPORT, dir, true)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(None)
}

fn create_import(config: &Root, source: [u8; 32], space: &mut Space) -> Result<Root> {
    let binding = encode(&source)?;
    space.charge_file(0)?;
    space.charge_file(binding.len())?;
    let dir = storage::create_private_dir(config, IMPORT)?;
    private::check_private_dir(&dir)?;
    private::replace(&dir, IMPORT_SOURCE, &binding)?;
    storage::sync(&dir)?;
    storage::sync(config)?;
    Ok(dir)
}

fn import_run_dir(ledger: &Root, id: &str, space: &mut Space) -> Result<Root> {
    let name = hex(&digest(id.as_bytes()));
    let dir = match ledger.open_dir(&name) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            space.charge_file(0)?;
            storage::create_private_dir(ledger, &name)?
        }
        Err(error) => return Err(error.into()),
    };
    private::check_private_dir(&dir)?;
    Ok(dir)
}

fn import_file(dir: &Root, name: &str, bytes: &[u8], space: &mut Space) -> Result<()> {
    match private::read(dir, name, bytes.len() as u64) {
        Ok(prior) if prior == bytes => Ok(()),
        Ok(_) => Err(Error::Storage),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            space.charge_file(bytes.len())?;
            Ok(private::replace(dir, name, bytes)?)
        }
        Err(error) => Err(error.into()),
    }
}

fn migrate(config: &Root) -> Result<Live> {
    let Some(file) = legacy_file(config)? else {
        return match config.open_dir(IMPORT) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Live::default()),
            _ => Err(Error::Storage),
        };
    };
    let mut input = BufReader::new(HashReader {
        input: file,
        hash: blake3::Hasher::new(),
    });
    let mut legacy: Legacy = serde_json::from_reader(&mut input).map_err(|_| Error::Storage)?;
    let source = *input.get_ref().hash.finalize().as_bytes();
    let mut live = Live {
        health: legacy.health,
        reconciling_stop: legacy.reconciling_stop,
        ..Live::default()
    };
    for (id, run) in &mut legacy.runs {
        if run
            .pending
            .as_ref()
            .is_some_and(|attempt| attempt.status == Status::Active)
        {
            live.active.insert(
                id.clone(),
                super::Reservation {
                    lane: run.lane,
                    attempt: run.pending.take().ok_or(Error::Storage)?,
                },
            );
        }
    }

    let mut transaction = Transaction::new(config, live, Default::default(), true)?;
    transaction.import_source = Some(source);
    let journal = encode(&transaction)?;
    let staged = matching_import(config, source)?;
    let mut space = Space::measure(config)?;
    space.reserve(&transaction.live, &transaction.updates, journal.len() + 1)?;
    let ledger = match staged {
        Some(dir) => dir,
        None => create_import(config, source, &mut space)?,
    };
    for (id, old) in legacy.runs {
        let dir = import_run_dir(&ledger, &id, &mut space)?;
        let mut run = Run::new(old.role, old.model, old.lane);
        run.sealed = old.sealed;
        run.pending = old.pending;
        for steps in old.receipts.chunks(SEGMENT_STEPS) {
            let segment = Segment::append(&mut run, steps.to_vec())?;
            import_file(&dir, &segment.name(), &encode(&segment)?, &mut space)?;
        }
        import_file(&dir, HEAD, &encode(&Entry::Model(run))?, &mut space)?;
        storage::sync(&dir)?;
    }
    for (id, builder) in legacy.scripts {
        let dir = import_run_dir(&ledger, &id, &mut space)?;
        import_file(&dir, HEAD, &encode(&Entry::Script(builder))?, &mut space)?;
        storage::sync(&dir)?;
    }
    storage::sync(&ledger)?;
    drop(ledger);
    if legacy_digest(config)? != Some(source) {
        return Err(Error::Storage);
    }
    publish_journal(config, &journal)?;
    apply(config, &transaction)?;
    Ok(transaction.live)
}

// The exact ID is stored in each occupied slot. Hashes choose the initial
// slot only. The table is private, sparse and discarded after verification.
pub(super) struct ReceiptIds {
    file: std::fs::File,
    slots: u64,
}

impl ReceiptIds {
    pub(super) fn storage_bytes(steps: usize) -> Result<usize> {
        steps.checked_mul(2 * Self::WIDTH).ok_or(Error::Storage)
    }

    const WIDTH: usize = super::super::MAX_IDENTIFIER_BYTES + 2;

    pub(super) fn new(root: &Root, steps: usize) -> Result<Self> {
        let slots = (steps as u64)
            .checked_mul(2)
            .filter(|slots| *slots > 0)
            .ok_or(Error::Storage)?;
        Ok(Self {
            file: storage::scratch(root)?,
            slots,
        })
    }

    pub(super) fn insert(&mut self, id: &str) -> Result<()> {
        if !identifier(id) {
            return Err(Error::Provenance);
        }
        let hash = digest(id.as_bytes());
        let mut index = u64::from_le_bytes(hash[..8].try_into().expect("eight bytes")) % self.slots;
        let mut record = [0; Self::WIDTH];
        record[..2].copy_from_slice(&(id.len() as u16).to_le_bytes());
        record[2..2 + id.len()].copy_from_slice(id.as_bytes());
        for _ in 0..self.slots {
            let offset = index
                .checked_mul(Self::WIDTH as u64)
                .ok_or(Error::Storage)?;
            let mut slot = [0; Self::WIDTH];
            let mut read = 0;
            while read < Self::WIDTH {
                let n = self.file.read_at(&mut slot[read..], offset + read as u64)?;
                if n == 0 {
                    break;
                }
                read += n;
            }
            if slot[..2] == [0, 0] {
                self.file.write_all_at(&record, offset)?;
                return Ok(());
            }
            if slot == record {
                return Err(Error::Provenance);
            }
            index = (index + 1) % self.slots;
        }
        Err(Error::Storage)
    }
}

#[cfg(test)]
mod tests;
