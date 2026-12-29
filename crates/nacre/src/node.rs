//! Prepare and supervise a checked private single-host pair.
#![allow(dead_code, reason = "The private-pair harness precedes node launch")]

use std::{
    io,
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::Mutex,
};

use nacre_codec::{Hash, List};
use nacre_host::publish::{StorageAllowance, StorageCharge};
use nacre_order::BlockHistory;
#[cfg(unix)]
use nacre_p2p::Sidecar;
use nacre_p2p::{DataProtocol, Hello, Net, Route, SidecarConfig};
use nacre_rules::Genesis;

#[cfg(unix)]
use nacre_host::publish::{Directory, EntryIdentity};
#[cfg(windows)]
use nacre_host::windows::files::{Directory, FileIdentity as EntryIdentity};

#[derive(Debug)]
pub(crate) enum Error {
    Definition(&'static str),
    #[cfg(windows)]
    Unavailable(&'static str),
    Store(io::Error),
    StoreChanged(PathBuf),
    StoreAlias,
    StoreApproval,
    Principal,
    Identity,
    RemotePin,
    MissingSeeds,
    Throughput,
    Sidecar(io::Error),
    Capacity(&'static str),
    Overflow,
}

/// The operator explicitly chooses the accepting history or pins a rejection
/// at its activation. Only a choice confirmed by the checked history is used.
#[derive(Clone, Copy)]
pub(crate) enum Split {
    Accept,
    Reject { activation: u64, digest: Hash },
}

pub(crate) struct CheckedDomain {
    protocol: DataProtocol,
    route: Route,
    split: Option<Hash>,
}

impl CheckedDomain {
    pub(crate) fn from_definition(
        genesis: &Genesis,
        history: &BlockHistory,
        choice: Split,
    ) -> Result<Self, Error> {
        let network = genesis.network.id();
        let genesis = genesis.hash();
        if history.network() != network || history.genesis_id() != genesis {
            return Err(Error::Definition("checked genesis and history differ"));
        }
        let fork = history.fork_at(u64::MAX);
        let split = match choice {
            Split::Accept if fork == 0 => None,
            Split::Reject { activation, digest }
                if fork != 0
                    && history.fork_at(activation) == fork
                    && history
                        .rejection_at(activation)
                        .is_some_and(|split| split.digest == digest) =>
            {
                Some(digest)
            }
            _ => return Err(Error::Definition("checked split differs")),
        };
        // The checked parameters select the data protocol: nacre-data/8 on a
        // founding network, which keeps its schema at every height.
        let protocol = if history.active().parameters.is_founding() {
            DataProtocol::Founding
        } else {
            DataProtocol::Origin
        };
        Ok(Self {
            protocol,
            route: Route {
                net: Net { network, fork },
                genesis,
            },
            split,
        })
    }

    fn hello(&self, kinds: List<u8, 128>) -> Hello {
        Hello {
            protocol: self.protocol,
            route: self.route,
            split: self.split,
            kinds,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StoreRole {
    Sidecar,
    Archive,
}

/// A pin captured for an already approved, exclusively managed directory.
/// Reuse the pin on restart and verify the current directory at that name.
#[derive(Debug)]
pub(crate) struct Store {
    path: PathBuf,
    id: EntryIdentity,
    principal: Hash,
    role: StoreRole,
}

impl Store {
    pub(crate) fn pin(path: &Path, principal: Hash, role: StoreRole) -> Result<Self, Error> {
        if !path.is_absolute() {
            return Err(Error::Store(io::Error::from(io::ErrorKind::InvalidInput)));
        }
        let id = store_identity(path).map_err(Error::Store)?;
        let canonical = path.canonicalize().map_err(Error::Store)?;
        if store_identity(&canonical).map_err(Error::Store)? != id {
            return Err(Error::StoreChanged(canonical));
        }
        Ok(Self {
            path: canonical,
            id,
            principal,
            role,
        })
    }

    fn check(&self) -> Result<(), Error> {
        if store_identity(&self.path).is_ok_and(|id| id == self.id) {
            Ok(())
        } else {
            Err(Error::StoreChanged(self.path.clone()))
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.id == other.id
            || self.path.starts_with(&other.path)
            || other.path.starts_with(&self.path)
    }
}

#[cfg(unix)]
fn store_identity(path: &Path) -> io::Result<EntryIdentity> {
    let named = path.symlink_metadata()?;
    if !named.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a directory",
        ));
    }
    let id = EntryIdentity::from_metadata(&Directory::open(path)?.metadata()?);
    if EntryIdentity::from_metadata(&named) != id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory changed",
        ));
    }
    Ok(id)
}

#[cfg(windows)]
fn store_identity(path: &Path) -> io::Result<EntryIdentity> {
    Directory::open(path).map(|directory| directory.identity())
}

pub(crate) struct Host<'a> {
    pub principal: Hash,
    pub sidecar: &'a Store,
    pub archive: &'a Store,
    /// Public transport keys approved with this host's sidecar store.
    pub noise: Hash,
    pub intercom: Hash,
    pub remote_noise: &'a [u8],
    pub bootstrap: Option<Vec<String>>,
    pub kinds: List<u8, 128>,
    pub throughput: u32,
    pub pending_bytes: u64,
    pub sidecar_space: StorageCharge,
    pub archive_space: StorageCharge,
}

pub(crate) struct Pair<'a> {
    pub definition: &'a CheckedDomain,
    pub bare: &'a Path,
    pub script: &'a Path,
    pub hosts: [Host<'a>; 2],
}

impl<'a> Pair<'a> {
    pub(crate) fn bind(self) -> Result<BoundPair<'a>, Error> {
        let [a, b] = &self.hosts;
        if a.principal == b.principal || [a.principal, b.principal].contains(&[0; 32]) {
            return Err(Error::Principal);
        }
        let identities = [a.noise, a.intercom, b.noise, b.intercom];
        if identities
            .iter()
            .enumerate()
            .any(|(i, key)| *key == [0; 32] || identities[..i].contains(key))
        {
            return Err(Error::Identity);
        }

        let stores = [a.sidecar, a.archive, b.sidecar, b.archive];
        for (i, store) in stores.iter().enumerate() {
            store.check()?;
            if stores[..i].iter().any(|other| store.overlaps(other)) {
                return Err(Error::StoreAlias);
            }
        }

        let demand = self
            .hosts
            .iter()
            .try_fold(Resources::default(), |total, host| {
                if host.sidecar.principal != host.principal
                    || host.sidecar.role != StoreRole::Sidecar
                    || host.archive.principal != host.principal
                    || host.archive.role != StoreRole::Archive
                {
                    return Err(Error::StoreApproval);
                }
                if host.throughput == 0 {
                    return Err(Error::Throughput);
                }
                if host.pending_bytes == 0 {
                    return Err(Error::Capacity("pending bytes"));
                }

                let bytes = |charge: StorageCharge| {
                    if charge.allocation_units == 0 || charge.entries == 0 {
                        return Err(Error::Capacity("store reservation"));
                    }
                    charge
                        .allocation_units
                        .checked_mul(charge.allocation_unit.get())
                        .ok_or(Error::Overflow)
                };
                let storage_bytes = add(bytes(host.sidecar_space)?, bytes(host.archive_space)?)?;
                let storage_entries = add(host.sidecar_space.entries, host.archive_space.entries)?;
                total.checked_add(Resources {
                    processes: 1,
                    pending_bytes: host.pending_bytes,
                    storage_bytes,
                    storage_entries,
                })
            })?;
        let [a, b] = self.hosts;
        let (a_noise, b_noise) = (a.noise, b.noise);
        let sidecars = [
            sidecar(self.definition, self.bare, self.script, a, b_noise)?,
            sidecar(self.definition, self.bare, self.script, b, a_noise)?,
        ];
        Ok(BoundPair {
            sidecars,
            stores,
            demand,
        })
    }
}

fn sidecar(
    definition: &CheckedDomain,
    bare: &Path,
    script: &Path,
    host: Host<'_>,
    expected_peer: Hash,
) -> Result<SidecarConfig, Error> {
    let remote: Hash = host.remote_noise.try_into().map_err(|_| Error::RemotePin)?;
    if remote == [0; 32] || remote != expected_peer {
        return Err(Error::RemotePin);
    }
    let seeds = host.bootstrap.ok_or(Error::MissingSeeds)?;
    let hello = definition.hello(host.kinds);

    let mut config = SidecarConfig::new_private(
        bare.to_path_buf(),
        script.to_path_buf(),
        host.sidecar.path().to_path_buf(),
        seeds,
        remote,
        hello,
    )
    .map_err(Error::Sidecar)?;
    config.throughput = host.throughput;
    config.pending_bytes = host.pending_bytes;
    Ok(config)
}

pub(crate) struct BoundPair<'a> {
    sidecars: [SidecarConfig; 2],
    stores: [&'a Store; 4],
    demand: Resources,
}

impl BoundPair<'_> {
    pub(crate) fn prepare<'a>(&'a self, capacity: &'a Capacity) -> Result<Plan<'a>, Error> {
        self.check_stores()?;
        Ok(Plan {
            pair: self,
            reservation: capacity.reserve(self.demand)?,
        })
    }

    fn check_stores(&self) -> Result<(), Error> {
        self.stores.iter().try_for_each(|store| store.check())
    }
}

pub(crate) struct Plan<'a> {
    pair: &'a BoundPair<'a>,
    reservation: Reservation<'a>,
}

impl<'a> Plan<'a> {
    pub(crate) fn sidecars(&self) -> &[SidecarConfig; 2] {
        &self.pair.sidecars
    }

    pub(crate) fn archives(&self) -> [&Path; 2] {
        [self.pair.stores[1].path(), self.pair.stores[3].path()]
    }

    pub(crate) fn check_stores(&self) -> Result<(), Error> {
        self.pair.check_stores()
    }

    pub(crate) fn reserved(&self) -> Resources {
        self.reservation.demand
    }

    /// Keep the host reservation until both supervisors have reaped their children.
    #[cfg(unix)]
    pub(crate) fn launch(self) -> Result<RunningPair<'a>, Error> {
        self.check_stores()?;
        let [a, b] = self.sidecars();
        let first = Sidecar::spawn(a.clone()).map_err(Error::Sidecar)?;
        self.check_stores()?;
        let second = Sidecar::spawn(b.clone()).map_err(Error::Sidecar)?;
        Ok(RunningPair {
            sidecars: [first, second],
            _plan: self,
        })
    }

    #[cfg(windows)]
    pub(crate) fn launch(self) -> Result<RunningPair<'a>, Error> {
        Err(Error::Unavailable("private loopback pair requires Unix"))
    }
}

pub(crate) struct RunningPair<'a> {
    // Drop the sidecars before releasing the process and storage allowance.
    #[cfg(unix)]
    sidecars: [Sidecar; 2],
    _plan: Plan<'a>,
}

#[cfg(unix)]
impl RunningPair<'_> {
    pub(crate) fn sidecars(&self) -> &[Sidecar; 2] {
        &self.sidecars
    }

    pub(crate) fn shutdown(self) -> Result<(), Error> {
        let [first, second] = self.sidecars.map(Sidecar::shutdown);
        first.and(second).map_err(Error::Sidecar)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Resources {
    pub processes: u64,
    pub pending_bytes: u64,
    pub storage_bytes: u64,
    pub storage_entries: u64,
}

fn add(a: u64, b: u64) -> Result<u64, Error> {
    a.checked_add(b).ok_or(Error::Overflow)
}

impl Resources {
    fn checked_add(self, other: Self) -> Result<Self, Error> {
        Ok(Self {
            processes: add(self.processes, other.processes)?,
            pending_bytes: add(self.pending_bytes, other.pending_bytes)?,
            storage_bytes: add(self.storage_bytes, other.storage_bytes)?,
            storage_entries: add(self.storage_entries, other.storage_entries)?,
        })
    }
}

/// A caller-supplied host envelope shared by plans admitted on this host.
pub(crate) struct Capacity {
    limit: Resources,
    used: Mutex<Resources>,
}

impl Capacity {
    pub(crate) fn new(limit: Resources) -> Self {
        Self {
            limit,
            used: Mutex::default(),
        }
    }

    pub(crate) fn used(&self) -> Resources {
        *self.used.lock().expect("private host capacity lock")
    }

    fn reserve(&self, demand: Resources) -> Result<Reservation<'_>, Error> {
        let mut used = self.used.lock().expect("private host capacity lock");
        let next = used.checked_add(demand)?;
        if next.processes > self.limit.processes {
            return Err(Error::Capacity("launched processes"));
        }
        if next.pending_bytes > self.limit.pending_bytes {
            return Err(Error::Capacity("pending bytes"));
        }
        StorageAllowance {
            bytes: self.limit.storage_bytes,
            entries: self.limit.storage_entries,
        }
        .check(StorageCharge {
            allocation_unit: NonZeroU64::MIN,
            allocation_units: next.storage_bytes,
            entries: next.storage_entries,
        })
        .map_err(|_| Error::Capacity("store reservation"))?;
        *used = next;
        Ok(Reservation {
            capacity: self,
            demand,
        })
    }
}

struct Reservation<'a> {
    capacity: &'a Capacity,
    demand: Resources,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let mut used = self
            .capacity
            .used
            .lock()
            .expect("private host capacity lock");
        used.processes -= self.demand.processes;
        used.pending_bytes -= self.demand.pending_bytes;
        used.storage_bytes -= self.demand.storage_bytes;
        used.storage_entries -= self.demand.storage_entries;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize)]
    #[serde(remote = "StoreRole")]
    enum ApprovalRole {
        Sidecar,
        Archive,
    }

    /// The fixture operator's approval, including the identity at approval time.
    #[derive(Serialize, Deserialize)]
    pub(crate) struct StoreApproval {
        path: PathBuf,
        #[serde(with = "ApprovalRole")]
        role: StoreRole,
        principal: Hash,
        identity: SavedIdentity,
    }

    #[cfg(unix)]
    type SavedIdentity = (u64, u64);
    #[cfg(windows)]
    type SavedIdentity = (u64, [u8; 16]);

    impl StoreApproval {
        pub(crate) fn capture(store: &Store) -> Result<Self, Error> {
            Ok(Self {
                path: store.path.clone(),
                principal: store.principal,
                role: store.role,
                identity: Self::identity(store)?,
            })
        }

        pub(crate) fn restore(self) -> Result<Store, Error> {
            let store = Store::pin(&self.path, self.principal, self.role)?;
            if store.path != self.path || Self::identity(&store)? != self.identity {
                return Err(Error::StoreChanged(self.path));
            }
            Ok(store)
        }

        #[cfg(unix)]
        fn identity(store: &Store) -> Result<SavedIdentity, Error> {
            use std::os::unix::fs::MetadataExt;

            let metadata = Directory::open(store.path())
                .and_then(|directory| directory.metadata())
                .map_err(Error::Store)?;
            if EntryIdentity::from_metadata(&metadata) != store.id {
                return Err(Error::StoreChanged(store.path.clone()));
            }
            Ok((metadata.dev(), metadata.ino()))
        }

        #[cfg(windows)]
        fn identity(store: &Store) -> Result<SavedIdentity, Error> {
            store.check()?;
            Ok((store.id.volume_serial, store.id.id))
        }
    }
}
