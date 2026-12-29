//! In-memory authenticated state tree (spec 08 §2).
//!
//! The logical key path reads bytes in order, most significant bit first.
//! Values are their canonical NBE bytes and IDs use the encoding prescribed
//! for their state space. Object validation belongs to the caller.

#![forbid(unsafe_code)]

use nacre_codec::{Hash, HashContext, h};

mod proofs;

pub use proofs::{
    AuthenticatedHeader, LedgerProof, MAX_LEDGER_PROOF_BYTES, MAX_VALUE_BYTES, StateProof,
    verify_balance_proof,
};

pub type Key = [u8; 32];
pub const EMPTY_ROOT: Hash = [0; 32];
const KEY_BITS: usize = 256;

/// Derive a state key from the state-space byte and encoded ID.
pub fn state_key(space: u8, id: &[u8]) -> Key {
    let mut input = Vec::with_capacity(1 + id.len());
    input.push(space);
    input.extend_from_slice(id);
    h(HashContext::StateKey, &input)
}

/// Derive the object ID for an object created by a transaction action.
/// Indices are zero-based; `creation_index` counts allocations within the
/// outer action in depth-first execution order (08 §2.1).
pub fn object_id(tx_id: &Hash, action_index: u16, creation_index: u32, space: u8) -> Hash {
    h(
        HashContext::ObjectId,
        &object_id_input(tx_id, action_index, creation_index, space),
    )
}

fn object_id_input(tx_id: &Hash, action_index: u16, creation_index: u32, space: u8) -> [u8; 39] {
    let mut input = [0; 39];
    input[..32].copy_from_slice(tx_id);
    input[32..34].copy_from_slice(&action_index.to_le_bytes());
    input[34..38].copy_from_slice(&creation_index.to_le_bytes());
    input[38] = space;
    input
}

pub fn value_hash(value: &[u8]) -> Hash {
    h(HashContext::StateValue, value)
}

/// Hash a leaf using its key and precomputed state-value hash.
pub fn leaf_hash(key: &Key, value_hash: &Hash) -> Hash {
    let mut input = [0; 64];
    input[..32].copy_from_slice(key);
    input[32..].copy_from_slice(value_hash);
    h(HashContext::StateLeaf, &input)
}

/// Hash a logical internal node. This is used only for subtrees containing at
/// least two leaves, including when one of the child subtrees is empty.
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut input = [0; 64];
    input[..32].copy_from_slice(left);
    input[32..].copy_from_slice(right);
    h(HashContext::StateNode, &input)
}

fn bit(key: &Key, depth: usize) -> bool {
    key[depth / 8] & (0x80 >> (depth % 8)) != 0
}

// Only the changed search path is copied on a fork. Payloads and the
// untouched child of every branch remain shared with all earlier roots.
use std::sync::Arc;
type Link = Option<Arc<Node>>;

#[derive(Clone, Debug)]
struct Leaf {
    key: Key,
    value: Vec<u8>,
    preimage: Option<Vec<u8>>,
    value_hash: Hash,
    hash: Hash,
}

impl Leaf {
    fn new(key: Key, value: Vec<u8>) -> Self {
        let value_hash = value_hash(&value);
        Self {
            key,
            value,
            value_hash,
            preimage: None,
            hash: leaf_hash(&key, &value_hash),
        }
    }
}

/// Empty nodes are represented by absent links. A leaf occupies the entire
/// maximal singleton subtree. Each branch has a cached content hash and two
/// child links, which can later become hashes referencing stored nodes.
#[derive(Clone, Debug)]
enum Node {
    Leaf(Leaf),
    Branch { left: Link, right: Link, hash: Hash },
}

impl Node {
    fn hash(&self) -> Hash {
        match self {
            Self::Leaf(leaf) => leaf.hash,
            Self::Branch { hash, .. } => *hash,
        }
    }
}

fn link_hash(link: &Link) -> Hash {
    link.as_deref().map_or(EMPTY_ROOT, Node::hash)
}

/// Form a compressed node for the children of a logical depth. If deletion
/// leaves a single leaf, promote it; a surviving branch must keep its depth.
fn branch(left: Link, right: Link) -> Link {
    match (left.as_deref(), right.as_deref()) {
        (None, None) => None,
        (Some(Node::Leaf(_)), None) => left,
        (None, Some(Node::Leaf(_))) => right,
        _ => {
            let hash = node_hash(&link_hash(&left), &link_hash(&right));
            Some(Arc::new(Node::Branch { left, right, hash }))
        }
    }
}

fn leaf_link(leaf: Leaf) -> Link {
    Some(Arc::new(Node::Leaf(leaf)))
}

/// Two distinct leaves share a prefix until the first differing bit. Keep
/// hashing the unary ancestors because each contains more than one leaf.
fn join_leaves(old: Leaf, new: Leaf, depth: usize) -> Link {
    match (bit(&old.key, depth), bit(&new.key, depth)) {
        (false, true) => branch(leaf_link(old), leaf_link(new)),
        (true, false) => branch(leaf_link(new), leaf_link(old)),
        (false, false) => branch(join_leaves(old, new, depth + 1), None),
        (true, true) => branch(None, join_leaves(old, new, depth + 1)),
    }
}

fn insert(node: Link, new: Leaf, depth: usize) -> (Link, Option<Vec<u8>>) {
    let Some(node) = node else {
        return (leaf_link(new), None);
    };
    match Arc::unwrap_or_clone(node) {
        Node::Leaf(old) if old.key == new.key => (leaf_link(new), Some(old.value)),
        Node::Leaf(old) => (join_leaves(old, new, depth), None),
        Node::Branch { left, right, .. } => {
            if bit(&new.key, depth) {
                let (right, old) = insert(right, new, depth + 1);
                (branch(left, right), old)
            } else {
                let (left, old) = insert(left, new, depth + 1);
                (branch(left, right), old)
            }
        }
    }
}

fn delete(node: Link, key: &Key, depth: usize) -> (Link, Option<Vec<u8>>) {
    let Some(node) = node else {
        return (None, None);
    };
    match Arc::unwrap_or_clone(node) {
        Node::Leaf(leaf) if leaf.key == *key => (None, Some(leaf.value)),
        Node::Leaf(leaf) => (leaf_link(leaf), None),
        Node::Branch { left, right, .. } => {
            if bit(key, depth) {
                let (right, old) = delete(right, key, depth + 1);
                (branch(left, right), old)
            } else {
                let (left, old) = delete(left, key, depth + 1);
                (branch(left, right), old)
            }
        }
    }
}

/// A binary sparse Merkle tree that compresses empty and singleton subtrees.
/// The root is cached; each mutation walks at most 256 logical branch levels.
#[derive(Clone, Debug, Default)]
pub struct StateTree {
    root: Link,
}

impl StateTree {
    /// Heap needed to copy the deepest possible path in a retained tree.
    pub fn path_capacity_bytes() -> u128 {
        (KEY_BITS + 1) as u128 * Self::node_capacity_bytes()
    }

    pub fn node_capacity_bytes() -> u128 {
        (size_of::<Node>() + 2 * size_of::<usize>()) as u128
    }

    pub fn new() -> Self {
        Self::default()
    }

    pub fn root(&self) -> Hash {
        link_hash(&self.root)
    }

    /// Visit each leaf in state-key order, including its optional typed preimage.
    pub fn visit_leaves<E>(
        &self,
        mut visit: impl FnMut(&Key, Option<&[u8]>, &[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        fn walk<E>(
            link: &Link,
            visit: &mut impl FnMut(&Key, Option<&[u8]>, &[u8]) -> Result<(), E>,
        ) -> Result<(), E> {
            match link.as_deref() {
                None => Ok(()),
                Some(Node::Leaf(leaf)) => visit(&leaf.key, leaf.preimage.as_deref(), &leaf.value),
                Some(Node::Branch { left, right, .. }) => {
                    walk(left, visit)?;
                    walk(right, visit)
                }
            }
        }
        walk(&self.root, &mut visit)
    }

    pub fn get(&self, key: &Key) -> Option<&[u8]> {
        self.leaf(key).map(|leaf| leaf.value.as_slice())
    }

    /// Optional local key preimage index. This metadata never enters a hash.
    pub fn key_preimage(&self, key: &Key) -> Option<&[u8]> {
        self.leaf(key)?.preimage.as_deref()
    }

    /// Estimated heap allocated by ordinary nodes and indexed leaves. Shared
    /// nodes count once across trees visited with the same address set.
    pub fn capacity_bytes(&self, seen: &mut impl nacre_codec::SeenAddresses) -> (u128, u128) {
        fn visit(link: &Link, seen: &mut impl nacre_codec::SeenAddresses, out: &mut (u128, u128)) {
            let Some(node) = link else { return };
            if !seen.insert(Arc::as_ptr(node) as usize) {
                return;
            }
            let bytes = (size_of::<Node>() + 2 * size_of::<usize>()) as u128;
            match node.as_ref() {
                Node::Leaf(leaf) => {
                    let key = leaf.preimage.as_ref();
                    let value = bytes
                        + leaf.value.capacity() as u128
                        + key.map_or(0, |key| key.capacity() as u128);
                    if key.is_some() {
                        out.1 += value;
                    } else {
                        out.0 += value;
                    }
                }
                Node::Branch { left, right, .. } => {
                    out.0 += bytes;
                    visit(left, seen, out);
                    visit(right, seen, out);
                }
            }
        }
        let mut bytes = (0, 0);
        visit(&self.root, seen, &mut bytes);
        bytes
    }

    pub fn insert_indexed(&mut self, key: Key, value: Vec<u8>, preimage: Vec<u8>) {
        let mut leaf = Leaf::new(key, value);
        leaf.preimage = Some(preimage);
        self.root = insert(self.root.take(), leaf, 0).0;
    }

    fn leaf(&self, key: &Key) -> Option<&Leaf> {
        let mut node = self.root.as_deref();
        let mut depth = 0;
        while let Some(current) = node {
            match current {
                Node::Leaf(leaf) => return (leaf.key == *key).then_some(leaf),
                Node::Branch { left, right, .. } => {
                    node = if bit(key, depth) { right } else { left }.as_deref();
                    depth += 1;
                }
            }
        }
        None
    }

    /// Insert or replace a value, returning its previous value if present.
    pub fn insert(&mut self, key: Key, value: Vec<u8>) -> Option<Vec<u8>> {
        let (root, previous) = insert(self.root.take(), Leaf::new(key, value), 0);
        self.root = root;
        previous
    }

    /// Replace an existing value. If the key is absent, leave the tree intact.
    pub fn update(&mut self, key: Key, value: Vec<u8>) -> Option<Vec<u8>> {
        self.get(&key)?;
        self.insert(key, value)
    }

    /// Remove a value if present, returning the removed value.
    pub fn delete(&mut self, key: &Key) -> Option<Vec<u8>> {
        let (root, previous) = delete(self.root.take(), key, 0);
        self.root = root;
        previous
    }

    /// Produce an inclusion or non-inclusion proof for the requested key.
    pub fn prove(&self, key: &Key) -> Proof {
        let mut siblings = Vec::new();
        let mut node = self.root.as_deref();
        let terminal = loop {
            match node {
                None => break Terminal::Empty,
                Some(Node::Leaf(leaf)) => {
                    break Terminal::Leaf {
                        key: leaf.key,
                        value_hash: leaf.value_hash,
                    };
                }
                Some(Node::Branch { left, right, .. }) => {
                    let (child, sibling) = if bit(key, siblings.len()) {
                        (right, left)
                    } else {
                        (left, right)
                    };
                    siblings.push(link_hash(sibling));
                    node = child.as_deref();
                }
            }
        };
        Proof { siblings, terminal }
    }
}

/// A witness for the empty or singleton subtree reached by the query path.
/// A singleton witness for a different key proves absence in that subtree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Terminal {
    Empty,
    Leaf { key: Key, value_hash: Hash },
}

/// The sibling hashes in root-to-terminal order, one for each logical branch
/// level, and the terminal witness. This is the raw in-memory proof used by
/// the tree; [`StateProof`] provides the checked NBE encoding from 08 §2.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proof {
    pub siblings: Vec<Hash>,
    pub terminal: Terminal,
}

impl Proof {
    fn has_canonical_depth(&self) -> bool {
        self.siblings.len() <= KEY_BITS && self.siblings.last() != Some(&EMPTY_ROOT)
    }
}

/// Check a proof against a trusted root using only the key, expected value
/// (Some for inclusion, None for non-inclusion), and proof. The terminal
/// witness must lie within the queried subtree at the indicated depth.
pub fn verify_proof(root: &Hash, key: &Key, value: Option<&[u8]>, proof: &Proof) -> bool {
    let depth = proof.siblings.len();
    if !proof.has_canonical_depth() {
        return false;
    }
    let mut hash = match (&proof.terminal, value) {
        (Terminal::Empty, None) => EMPTY_ROOT,
        (
            Terminal::Leaf {
                key: witness,
                value_hash: witness_value,
            },
            expected,
        ) => {
            if (0..depth).any(|level| bit(key, level) != bit(witness, level)) {
                return false;
            }
            match expected {
                Some(value) if witness == key && value_hash(value) == *witness_value => {}
                None if witness != key => {}
                _ => return false,
            }
            leaf_hash(witness, witness_value)
        }
        _ => return false,
    };
    for (level, sibling) in proof.siblings.iter().enumerate().rev() {
        hash = if bit(key, level) {
            node_hash(sibling, &hash)
        } else {
            node_hash(&hash, sibling)
        };
    }
    hash == *root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn allocation_vectors() {
        // Computed independently with nacre_ref.nbe.
        let tx = [0x12; 32];
        let old_input = [&tx[..], &[0x34, 0x12, 4]].concat();
        let old_id = h(HashContext::ObjectId, &old_input);
        assert_eq!(
            hex(&old_input),
            "1212121212121212121212121212121212121212121212121212121212121212341204"
        );
        assert_eq!(
            hex(&old_id),
            "edd0bb38a6b020a1648d985eb609031b953fdc58fde94592bb461f9b0e7d9219"
        );

        for (creation, input, id) in [
            (
                0,
                "121212121212121212121212121212121212121212121212121212121212121234120000000004",
                "1f29f3dcbe7c36b7da2943c9810d0ee454c1843cca82a81906176f7aa1ecf69e",
            ),
            (
                1,
                "121212121212121212121212121212121212121212121212121212121212121234120100000004",
                "d0e6f26775c41caa4369f980778e4482d26e2dc1a7176ec3c38bb64c02a5a2eb",
            ),
            (
                0x01020304,
                "121212121212121212121212121212121212121212121212121212121212121234120403020104",
                "71c6fcaa4b5ff51927a47c8a166a8ccaaad166c8a4e3bee42b5033c9ec419153",
            ),
        ] {
            assert_eq!(hex(&object_id_input(&tx, 0x1234, creation, 4)), input);
            let actual = object_id(&tx, 0x1234, creation, 4);
            assert_eq!(hex(&actual), id);
            assert_ne!(actual, old_id);
        }
    }
}
