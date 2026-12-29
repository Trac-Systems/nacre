//! Exercise the real metered format on test-owned files without a daemon root.

use std::{
    fs,
    path::{Path, PathBuf},
};

use nacre_host::windows::files::{Directory, Name};

use crate::local::journal::{
    self, Budget, Error, GrantId,
    storage::{PrivateFile, TestTree, open_dir, sync_dir},
    usage::{self, Ceiling, Owner, Store},
};

type Result<T> = std::result::Result<T, Error>;

const USAGE: &str = "usage.v1";
const NEXT: &str = "usage.next";

pub(super) struct Fixture {
    pub(super) data: PathBuf,
    _tree: TestTree,
}

impl Fixture {
    pub(super) fn new() -> Self {
        let tree = TestTree::new();
        Self {
            data: tree.0.clone(),
            _tree: tree,
        }
    }

    pub(super) fn data_path(&self) -> &Path {
        &self.data
    }
}

fn journal_dir(data: &Path) -> Result<Directory> {
    let parent = Directory::open_private(data)?;
    Ok(open_dir(&parent, "journal", true)?.expect("created journal directory"))
}

/// Create a private file holding an empty usage log, or open the existing one.
fn open_usage(dir: &Directory, name: &str) -> Result<PrivateFile> {
    match dir.create_file(&Name::text(name)?) {
        Ok(file) => {
            let mut file = PrivateFile::from_handle(file);
            usage::write_empty(&mut file)?;
            file.sync_all()?;
            drop(file);
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    Ok(PrivateFile::mutable(dir, name)?)
}

pub(super) struct FileJournal {
    path: PathBuf,
    store: Store,
}

impl FileJournal {
    pub(super) fn open(data: &Path) -> Result<Self> {
        let dir = journal_dir(data)?;
        let file = open_usage(&dir, USAGE)?;
        Ok(Self {
            path: data.join("journal").join(USAGE),
            store: Store::open(file)?,
        })
    }

    pub(super) fn metered(&self) -> Result<&Store> {
        self.store.ready()?;
        Ok(&self.store)
    }

    pub(super) fn metered_mut(&mut self) -> Result<&mut Store> {
        self.store.ready()?;
        Ok(&mut self.store)
    }

    pub(super) fn provision_metered(
        &mut self,
        id: GrantId,
        owner: Owner,
        original: Ceiling,
    ) -> Result<()> {
        self.store.provision(id, owner, original)
    }

    pub(super) fn usage(&self, id: GrantId) -> Result<&Budget> {
        self.store.usage(id).ok_or(Error::UnknownGrant)
    }

    pub(super) fn compact(mut self, ended: impl Fn(GrantId, &Budget) -> bool) -> Result<Self> {
        let retiring: Vec<_> = self
            .store
            .ids()
            .filter(|&id| ended(id, self.store.usage(id).unwrap()))
            .collect();
        for id in retiring {
            self.store.close(id)?;
        }
        let parent = self.path.parent().expect("journal directory").to_owned();
        let dir = journal_dir(parent.parent().expect("data directory"))?;
        let mut next = PrivateFile::from_handle(dir.create_file(&Name::text(NEXT)?)?);
        self.store.checkpoint(&mut next)?;
        drop(next);
        let Self { path, store } = self;
        drop(store);
        // No handle remains open on either name, so the replacement is plain.
        fs::rename(parent.join(NEXT), &path)?;
        sync_dir(&dir)?;
        let file = PrivateFile::mutable(&dir, USAGE)?;
        Ok(Self {
            path,
            store: Store::open(file)?,
        })
    }
}

/// The Windows daemon journal opens, reopens and serves its metered store.
pub(super) fn host_journal_opens() {
    let tree = TestTree::new();
    let root = tree.root();
    let journal = journal::Journal::open(&root).unwrap();
    assert!(matches!(journal::Journal::open(&root), Err(Error::Busy)));
    assert!(journal.metered().is_ok());
    drop(journal);
    assert!(journal::Journal::open(&root).unwrap().metered().is_ok());
}
