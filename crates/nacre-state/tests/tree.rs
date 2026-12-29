use nacre_codec::{Hash, HashContext, h};
use nacre_state::{
    EMPTY_ROOT, Key, Proof, StateTree, Terminal, object_id, state_key, verify_proof,
};
use proptest::prelude::*;
use std::collections::BTreeMap;

// A straightforward recursive computation from the whole set, with no
// cached hashes or mutable tree nodes. It explores both logical children
// whenever the current subtree contains multiple keys.
fn reference_root(entries: &[(&Key, &Vec<u8>)], depth: usize) -> Hash {
    match entries {
        [] => [0; 32],
        [(key, value)] => h(
            HashContext::StateLeaf,
            &[key.as_slice(), &h(HashContext::StateValue, value)].concat(),
        ),
        _ => {
            let mask = 1 << (7 - depth % 8);
            let boundary = entries.partition_point(|(key, _)| key[depth / 8] & mask == 0);
            let (left, right) = entries.split_at(boundary);
            let left = reference_root(left, depth + 1);
            let right = reference_root(right, depth + 1);
            h(HashContext::StateNode, &[left, right].concat())
        }
    }
}

fn map_root(map: &BTreeMap<Key, Vec<u8>>) -> Hash {
    reference_root(&map.iter().collect::<Vec<_>>(), 0)
}

fn hex(hash: Hash) -> String {
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn assert_proof(tree: &StateTree, key: &Key, expected: Option<&[u8]>) {
    assert_eq!(tree.get(key), expected);
    let proof = tree.prove(key);
    assert!(verify_proof(&tree.root(), key, expected, &proof));
    if expected.is_some() {
        assert!(!verify_proof(&tree.root(), key, None, &proof));
    } else {
        assert!(!verify_proof(&tree.root(), key, Some(b""), &proof));
    }
}

#[test]
fn pinned_root_vectors() {
    let zero = [0; 32];
    let mut last = zero;
    last[31] = 1;
    let mut high = zero;
    high[0] = 0x80;
    let sets = [
        vec![],
        vec![(zero, vec![1])],
        vec![(zero, vec![1]), (high, vec![2])],
        vec![(zero, vec![1]), (last, vec![2])],
        vec![(zero, vec![1]), (last, vec![2]), (high, vec![3])],
    ];
    let expected = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "dec4219e67ab41c40fafc1b0365dc3ff7e9dfff7244d5bee63a5886cdf9d8855",
        "29100bde236f870b9f8087fd6b7885d5c44575d0e84404537b8baf2956f9fd2b",
        "4607fb49ee635e05834f89a10c7dc0cff1a54e99aa6c3a46c455abd7ab26529a",
        "5827c7f67c831e76d422e91f64eee72a4d145d33f7819ca4ae1f63b600db01af",
    ];
    for (entries, expected) in sets.into_iter().zip(expected) {
        let map: BTreeMap<_, _> = entries.iter().cloned().collect();
        let mut tree = StateTree::new();
        for (key, value) in entries {
            tree.insert(key, value);
        }
        let root = map_root(&map);
        assert_eq!(root, tree.root());
        assert_eq!(hex(root), expected);
    }
}

#[test]
fn key_and_object_id_encoding() {
    let account = [0x12; 32];
    let asset = [0x34; 32];
    let id = [account, asset].concat();
    let expected_key = h(HashContext::StateKey, &[&[2], id.as_slice()].concat());
    assert_eq!(state_key(2, &id), expected_key);
    assert_ne!(state_key(1, &id), expected_key);
    let expected_id = h(
        HashContext::ObjectId,
        &[account.as_slice(), &[0x34, 0x12, 0, 0, 0, 0, 4]].concat(),
    );
    assert_eq!(object_id(&account, 0x1234, 0, 4), expected_id);
}

#[test]
fn compressed_leaf_and_empty_witnesses() {
    let mut tree = StateTree::new();
    let a = [0; 32];
    let mut b = a;
    b[31] = 1;
    let mut c = a;
    c[0] = 0x80;
    assert_eq!(tree.root(), EMPTY_ROOT);
    assert_proof(&tree, &a, None);
    assert_eq!(tree.prove(&a).terminal, Terminal::Empty);
    assert_eq!(tree.delete(&a), None);
    assert_eq!(tree.update(a, vec![7]), None);
    assert_eq!(tree.root(), EMPTY_ROOT);
    assert_eq!(tree.insert(a, vec![]), None);
    let singleton = tree.root();
    assert_proof(&tree, &a, Some(b""));
    assert_proof(&tree, &b, None);
    assert!(tree.prove(&b).siblings.is_empty());
    assert!(matches!(tree.prove(&b).terminal, Terminal::Leaf { key, .. } if key == a));
    assert_eq!(tree.insert(b, vec![1]), None);
    let proof = tree.prove(&a);
    assert_eq!(proof.siblings.len(), 256);
    assert!(proof.siblings[..255].iter().all(|hash| *hash == EMPTY_ROOT));
    assert_proof(&tree, &a, Some(b""));
    assert_proof(&tree, &b, Some(&[1]));
    assert_proof(&tree, &c, None);
    assert_eq!(tree.prove(&c).terminal, Terminal::Empty);
    assert_eq!(tree.prove(&c).siblings.len(), 1);
    assert_eq!(tree.update(b, vec![2]), Some(vec![1]));
    assert_eq!(tree.insert(b, vec![3]), Some(vec![2]));
    assert_proof(&tree, &b, Some(&[3]));
    assert_eq!(tree.delete(&c), None);
    assert_eq!(tree.delete(&b), Some(vec![3]));
    assert_eq!(tree.root(), singleton);
    assert_eq!(tree.delete(&a), Some(vec![]));
    assert_eq!(tree.root(), EMPTY_ROOT);
}

#[test]
fn rejects_changed_proofs() {
    let mut tree = StateTree::new();
    let key = [0; 32];
    let mut other = key;
    other[0] = 0x80;
    tree.insert(key, vec![42]);
    tree.insert(other, vec![43]);
    let root = tree.root();
    let proof = tree.prove(&key);
    assert!(verify_proof(&root, &key, Some(&[42]), &proof));
    assert!(!verify_proof(&root, &key, Some(&[41]), &proof));
    assert!(!verify_proof(&root, &other, Some(&[42]), &proof));
    let mut changed = proof.clone();
    changed.siblings[0][31] ^= 1;
    assert!(!verify_proof(&root, &key, Some(&[42]), &changed));
    changed = proof.clone();
    changed.siblings.clear();
    assert!(!verify_proof(&root, &key, Some(&[42]), &changed));
    changed = proof.clone();
    if let Terminal::Leaf { value_hash, .. } = &mut changed.terminal {
        value_hash[0] ^= 1;
    }
    assert!(!verify_proof(&root, &key, Some(&[42]), &changed));
    assert!(!verify_proof(&root, &key, None, &proof));
    let mut absent = key;
    absent[1] = 1;
    let absence = tree.prove(&absent);
    assert!(verify_proof(&root, &absent, None, &absence));
    changed = absence.clone();
    changed.terminal = Terminal::Empty;
    assert!(!verify_proof(&root, &absent, None, &changed));
    assert!(!verify_proof(&root, &other, None, &absence));
    // The witness must match the prefix of the path. Construct a hash from
    // a leaf on the wrong side of a branch to exercise this check directly.
    let inconsistent = Proof {
        siblings: vec![[1; 32]],
        terminal: proof.terminal.clone(),
    };
    let wrong_root = nacre_state::node_hash(
        &[1; 32],
        &nacre_state::leaf_hash(&key, &nacre_state::value_hash(&[42])),
    );
    assert!(!verify_proof(&wrong_root, &other, None, &inconsistent));
    let overlong = Proof {
        siblings: vec![[1; 32]; 257],
        terminal: Terminal::Empty,
    };
    assert!(!verify_proof(&root, &absent, None, &overlong));
    let old_proof = tree.prove(&key);
    tree.insert(key, vec![99]);
    assert!(!verify_proof(&tree.root(), &key, Some(&[42]), &old_proof));
}

#[test]
fn rejects_noncanonical_deepest_zero_even_with_matching_root() {
    let key = [0; 32];
    let proof = Proof {
        siblings: vec![EMPTY_ROOT],
        terminal: Terminal::Empty,
    };
    let root = nacre_state::node_hash(&EMPTY_ROOT, &EMPTY_ROOT);
    assert!(!verify_proof(&root, &key, None, &proof));

    let digest = nacre_state::value_hash(b"value");
    let proof = Proof {
        siblings: vec![EMPTY_ROOT],
        terminal: Terminal::Leaf {
            key,
            value_hash: digest,
        },
    };
    let root = nacre_state::node_hash(&nacre_state::leaf_hash(&key, &digest), &EMPTY_ROOT);
    assert!(!verify_proof(&root, &key, Some(b"value"), &proof));

    let proof = Proof {
        siblings: vec![],
        terminal: Terminal::Empty,
    };
    assert!(verify_proof(&EMPTY_ROOT, &key, None, &proof));
}

fn key_strategy() -> impl Strategy<Value = Key> {
    prop_oneof![
        any::<Key>(),
        (0u8..16).prop_map(|last| {
            let mut key = [0; 32];
            key[31] = last;
            key
        }),
    ]
}

proptest! {
    #[test]
    fn mutations_match_reference_and_proofs(
        keys in prop::collection::vec(key_strategy(), 1..17),
        operations in prop::collection::vec((0usize..32, 0u8..3, prop::collection::vec(any::<u8>(), 0..32)), 1..60),
        query in any::<Key>(),
    ) {
        let mut tree = StateTree::new();
        let mut reference = BTreeMap::new();
        for (index, operation, value) in operations {
            let key = keys[index % keys.len()];
            match operation {
                0 => prop_assert_eq!(tree.insert(key, value.clone()), reference.insert(key, value)),
                1 => prop_assert_eq!(tree.delete(&key), reference.remove(&key)),
                _ => {
                    let previous = reference.get_mut(&key).map(|old| std::mem::replace(old, value.clone()));
                    prop_assert_eq!(tree.update(key, value), previous);
                }
            }
            prop_assert_eq!(tree.root(), map_root(&reference));
            assert_proof(&tree, &key, reference.get(&key).map(Vec::as_slice));
            assert_proof(&tree, &query, reference.get(&query).map(Vec::as_slice));
            // Of 256 possible final bytes at most 16 can occur in the set.
            let mut absent = query;
            for last in 0..=u8::MAX {
                absent[31] = last;
                if !reference.contains_key(&absent) { break; }
            }
            assert_proof(&tree, &absent, None);
        }
        let mut reversed = StateTree::new();
        for (&key, value) in reference.iter().rev() {
            reversed.insert(key, value.clone());
            assert_proof(&tree, &key, Some(value));
        }
        prop_assert_eq!(tree.root(), reversed.root());
    }
}
