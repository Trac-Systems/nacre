//! Canonical Nacre binary encoding, consensus hashing, and account addresses.

#![forbid(unsafe_code)]

mod address;
mod collections;
pub mod contributor_text;
mod encoding;
pub mod exam;
mod hash;
mod list_proof;
mod macros;

pub use address::{AccountId, AddressError, Network, PrivateNetworkId};
pub use collections::{BoundedBytes, BoundedString, List, SortedSet};
pub use encoding::{Decode, Encode, Error, Reader, VarU64, Versioned, decode_exact};
pub use hash::{
    Hash, HashContext, Hasher, MerkleFrontier, SafetyContext, h, h_fixture_unchecked, h_reader,
    h_safety, hash_object, hash_safety_object, merkle_empty, merkle_root, merkle_root_iter,
};
pub use list_proof::ListProof;

/// Deduplicate shared allocations during local memory accounting.
pub trait SeenAddresses {
    fn insert(&mut self, address: usize) -> bool;
}

impl SeenAddresses for std::collections::HashSet<usize> {
    fn insert(&mut self, address: usize) -> bool {
        std::collections::HashSet::insert(self, address)
    }
}
