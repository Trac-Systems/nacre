use std::io::{self, BufReader, Seek};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::{Entry, Error, Live, Receipt, Result, Run, Update};
use crate::local::{
    agent::{
        digest, hex, identifier,
        storage::{self, FileExt},
    },
    private,
    roots::Root,
};

const LEDGER: &str = "agent-ledger-v1";
const LIVE: &str = "agent-scheduler-v1.json";
const NEXT: &str = "agent-scheduler-next-v1.json";
const STAGED: &str = "agent-scheduler-staged-v1.json";
const LIVE_DIGEST: &str = "live-digest";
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent: Option<Parent>,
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
    ) -> Result<Self> {
        Ok(Self {
            live,
            updates,
            parent: Some(current_parent(config)?),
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
    let Some(mut live) = live else {
        return Ok(Live::default());
    };
    // Only the archive uses the revisions. The scheduler modifies the live fields.
    live.revision = None;
    live.ledger_revision = None;
    Ok(live)
}

fn recover(config: &Root) -> Result<()> {
    if let Some(transaction) = read::<Transaction>(config, NEXT)? {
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
    let transaction = Transaction::new(config, live, updates)?;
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
    let ledger = ledger(config, true)?.ok_or(Error::Storage)?;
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
