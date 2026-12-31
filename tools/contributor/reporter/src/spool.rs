//! A protected outbox of pending signed items for the reporter's own peer
//! process. Each item is stored once under its transport locator; the same
//! locator always names the same bytes, so a resend rewrites nothing.

use std::path::{Path, PathBuf};

use crate::{Error, Hash, Result, filing::Publish, hex, store};

/// The largest pending signed item, in bytes.
const ITEM_BYTES: u64 = 4_194_304;

pub struct Spool {
    dir: PathBuf,
}

impl Spool {
    pub fn open(dir: &Path) -> Result<Self> {
        store::ensure_private_dir(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    fn name(locator: &Hash) -> String {
        format!("{}.pending", hex(locator))
    }

    /// The stored item of `locator`, if any.
    pub fn item(&self, locator: &Hash) -> Result<Option<Vec<u8>>> {
        store::read_private(&self.dir.join(Self::name(locator)), ITEM_BYTES)
    }
}

impl Publish for Spool {
    fn publish(&mut self, locator: Hash, item: &[u8]) -> Result<()> {
        let mut hasher = nacre_p2p::gossip::transport_hasher(nacre_p2p::gossip::PENDING_KIND)
            .ok_or(Error::Invalid("pending locator"))?;
        hasher.update(item);
        if hasher.finalize() != locator {
            return Err(Error::Refused("item does not match its locator"));
        }
        match self.item(&locator)? {
            Some(stored) if stored == item => Ok(()),
            Some(_) => Err(Error::Uncertain("another item under the same locator")),
            None => store::replace_durable(&self.dir, &Self::name(&locator), item),
        }
    }
}
