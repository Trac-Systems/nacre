use nacre_codec::{Decode, Encode, Error, Hash, HashContext, List, Reader, VarU64, h};
use nacre_ledger::{
    AcceptedCommit, BountyRecord, BountyTerms, LedgerKey, LedgerLeaf, SettlementState,
};
use nacre_state::{
    AuthenticatedHeader, EMPTY_ROOT, Key, LedgerProof, MAX_LEDGER_PROOF_BYTES, MAX_VALUE_BYTES,
    Proof, StateProof, StateTree, Terminal, leaf_hash, node_hash, value_hash,
};

#[path = "fixtures/balance.rs"]
mod balance;
#[path = "fixtures/sparse.rs"]
mod sparse;

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn hash(text: &str) -> Hash {
    hex(text).try_into().unwrap()
}

fn version(reader: &mut Reader<'_>) -> Result<(), Error> {
    let actual = u16::decode(reader)?;
    if actual != 1 {
        return Err(Error::UnsupportedVersion {
            expected: 1,
            actual,
        });
    }
    Ok(())
}

// Stand-in bytes reserved for the raw tree's structural tests.
fn structural_value(_: &Key, reader: &mut Reader<'_>) -> Result<Vec<u8>, Error> {
    version(reader)?;
    let byte = u8::decode(reader)?;
    Ok(vec![1, 0, byte])
}

fn assert_structural_vector(tree: &StateTree, key: &Key, wire: &[u8]) {
    let built = tree.prove_ledger(key).unwrap();
    let decoded = LedgerProof::decode_exact(wire).unwrap();
    assert_eq!(built, decoded);
    assert_eq!(built.encode_to_vec(), wire);
    assert_eq!(decoded.key(), key);
    assert_eq!(decoded.value(), tree.get(key));
    let value = decoded.verify(&tree.root(), key, structural_value).unwrap();
    assert_eq!(value.as_deref(), tree.get(key));

    let state_wire = decoded.proof().encode_to_vec();
    assert!(wire.ends_with(&state_wire));
    assert_eq!(
        StateProof::decode_exact(&state_wire).unwrap().as_proof(),
        &tree.prove(key)
    );
    assert!(StateProof::decode_exact(&[state_wire.as_slice(), &[0]].concat()).is_err());
    assert!(LedgerProof::decode_exact(&wire[..wire.len() - 1]).is_err());
    assert!(LedgerProof::decode_exact(&[wire, &[0]].concat()).is_err());
}

#[test]
fn independent_sparse_paths_and_both_absences() {
    let wires = sparse::wires();
    assert_eq!(wires.len(), 13);
    let mut tree = StateTree::new();
    let mut last = [0; 32];
    last[31] = 1;
    let queries = [[0; 32], last, [0x80; 32], [0x40; 32]];
    assert_eq!(tree.root(), hash(sparse::ROOTS[0]));
    assert_structural_vector(&tree, &queries[0], &wires[0]);
    for (step, key) in queries[..3].iter().enumerate() {
        tree.insert(*key, vec![1, 0, b'A' + step as u8]);
        assert_eq!(tree.root(), hash(sparse::ROOTS[step + 1]));
        for (i, query) in queries.iter().enumerate() {
            assert_structural_vector(&tree, query, &wires[1 + step * 4 + i]);
        }
        if step == 0 {
            assert!(matches!(
                tree.prove(&queries[1]).terminal,
                Terminal::Leaf { .. }
            ));
        } else {
            assert_eq!(tree.prove(&queries[3]).terminal, Terminal::Empty);
            let proof = tree.prove_ledger(&queries[0]).unwrap();
            assert_eq!(proof.proof().as_proof().siblings.len(), 256);
        }
    }
    // Sparse path and envelope both have independently delimited embedded forms.
    let joined = [wires[0].as_slice(), &wires[1]].concat();
    let mut reader = Reader::new(&joined);
    assert_eq!(
        LedgerProof::decode(&mut reader).unwrap().encode_to_vec(),
        wires[0]
    );
    assert_eq!(
        LedgerProof::decode(&mut reader).unwrap().encode_to_vec(),
        wires[1]
    );
    assert_eq!(reader.remaining(), 0);
}

#[test]
fn sparse_wire_rejections() {
    let wires = sparse::wires();
    let empty = &wires[0];
    let mut invalid_option = empty.clone();
    invalid_option[34] = 2;
    assert_eq!(
        LedgerProof::decode_exact(&invalid_option),
        Err(Error::InvalidOptionTag(2))
    );
    let mut invalid_terminal = empty.clone();
    invalid_terminal[36] = 2;
    assert_eq!(
        LedgerProof::decode_exact(&invalid_terminal),
        Err(Error::UnknownEnumTag(2))
    );
    let nested_version = [&empty[..35], &[1, 0], &empty[35..]].concat();
    assert!(LedgerProof::decode_exact(&nested_version).is_err());
    let mut wrong_version = empty.clone();
    wrong_version[0] = 2;
    assert!(LedgerProof::decode_exact(&wrong_version).is_err());
    assert!(LedgerProof::decode_exact(&empty[2..]).is_err());
    let nonminimal = [&empty[..35], &[0x80, 0], &empty[36..]].concat();
    assert_eq!(
        LedgerProof::decode_exact(&nonminimal),
        Err(Error::NonMinimalVarint)
    );

    let mut too_deep = VarU64(257).encode_to_vec();
    too_deep.extend_from_slice(&[1; 257 * 32]);
    too_deep.push(0);
    assert!(matches!(
        StateProof::decode_exact(&too_deep),
        Err(Error::LengthLimit {
            length: 257,
            max: 256
        })
    ));
    assert!(
        StateProof::try_from(Proof {
            siblings: vec![[1; 32]; 257],
            terminal: Terminal::Empty
        })
        .is_err()
    );

    let mut zero_deepest = vec![1];
    zero_deepest.extend_from_slice(&EMPTY_ROOT);
    zero_deepest.push(0);
    assert_eq!(
        StateProof::decode_exact(&zero_deepest),
        Err(Error::InvalidValue("state proof deepest sibling"))
    );
    assert!(
        StateProof::try_from(Proof {
            siblings: vec![EMPTY_ROOT],
            terminal: Terminal::Leaf {
                key: [0; 32],
                value_hash: [1; 32]
            }
        })
        .is_err()
    );

    let wire = &wires[1];
    for end in 0..wire.len() {
        assert!(LedgerProof::decode_exact(&wire[..end]).is_err());
    }
    let nested_version = [&wire[..39], &[1, 0], &wire[39..]].concat();
    assert!(LedgerProof::decode_exact(&nested_version).is_err());
}

#[test]
fn sparse_path_membership_and_callback_rejections() {
    let key = [0; 32];
    let other = [0x80; 32];
    let value = vec![1, 0, b'A'];
    let mut tree = StateTree::new();
    tree.insert(key, value.clone());
    let root = tree.root();
    let present = tree.prove_ledger(&key).unwrap();
    let absent = tree.prove_ledger(&other).unwrap();
    assert!(present.verify(&root, &other, structural_value).is_err());
    assert!(present.verify(&EMPTY_ROOT, &key, structural_value).is_err());
    assert_eq!(
        absent
            .verify(&root, &other, |_, _| -> Result<(), Error> {
                panic!("absence has no value")
            })
            .unwrap(),
        None
    );

    let omitted = LedgerProof::new(key, None, present.proof().clone()).unwrap();
    assert!(omitted.verify(&root, &key, structural_value).is_err());
    let spurious = LedgerProof::new(other, Some(value.clone()), absent.proof().clone()).unwrap();
    assert!(spurious.verify(&root, &other, structural_value).is_err());
    let changed = LedgerProof::new(key, Some(vec![1, 0, b'B']), present.proof().clone()).unwrap();
    assert!(changed.verify(&root, &key, structural_value).is_err());
    let empty = StateProof::try_from(Proof {
        siblings: vec![],
        terminal: Terminal::Empty,
    })
    .unwrap();
    let spurious = LedgerProof::new(other, Some(value.clone()), empty).unwrap();
    assert!(
        spurious
            .verify(&EMPTY_ROOT, &other, structural_value)
            .is_err()
    );

    let sibling = [1; 32];
    let digest = value_hash(&value);
    let wrong_prefix = StateProof::try_from(Proof {
        siblings: vec![sibling],
        terminal: Terminal::Leaf {
            key: other,
            value_hash: digest,
        },
    })
    .unwrap();
    let matching_root = node_hash(&leaf_hash(&other, &digest), &sibling);
    let wrong_prefix = LedgerProof::new(key, None, wrong_prefix).unwrap();
    assert!(
        wrong_prefix
            .verify(&matching_root, &key, structural_value)
            .is_err()
    );

    // A matched value hash is insufficient if the space-specific codec fails
    // or leaves unread bytes in the value.
    assert_eq!(
        present.verify(&root, &key, |_, _| Ok(())),
        Err(Error::TrailingBytes(3))
    );
    assert!(
        present
            .verify(&root, &key, |_, _| -> Result<(), Error> {
                Err(Error::InvalidValue("leaf type"))
            })
            .is_err()
    );
}

#[test]
fn ledger_value_and_enclosing_bounds() {
    let key = [0; 32];
    let mut tree = StateTree::new();
    let mut value = vec![0x42; MAX_VALUE_BYTES];
    value[..2].copy_from_slice(&[1, 0]);
    tree.insert(key, value);
    let proof = tree.prove_ledger(&key).unwrap();
    let encoded = proof.encode_to_vec();
    let decoded = LedgerProof::decode_exact(&encoded).unwrap();
    assert_eq!(
        decoded
            .verify(&tree.root(), &key, |_, reader| Ok(reader
                .take(MAX_VALUE_BYTES)?
                .len()))
            .unwrap(),
        Some(MAX_VALUE_BYTES)
    );
    let overlong = vec![0; MAX_VALUE_BYTES + 1];
    assert!(
        matches!(LedgerProof::new(key, Some(overlong), proof.proof().clone()), Err(Error::LengthLimit { length, max: MAX_VALUE_BYTES }) if length == (MAX_VALUE_BYTES+1) as u64)
    );
    let mut overlong_wire = encoded[..35].to_vec();
    VarU64((MAX_VALUE_BYTES + 1) as u64).encode(&mut overlong_wire);
    assert!(
        matches!(LedgerProof::decode_exact(&overlong_wire), Err(Error::LengthLimit { length, max: MAX_VALUE_BYTES }) if length == (MAX_VALUE_BYTES+1) as u64)
    );

    let mut enclosing = encoded.clone();
    enclosing.resize(MAX_LEDGER_PROOF_BYTES, 0);
    assert_eq!(
        LedgerProof::decode_exact(&enclosing),
        Err(Error::TrailingBytes(MAX_LEDGER_PROOF_BYTES - encoded.len()))
    );
    enclosing.push(0);
    assert_eq!(
        LedgerProof::decode_exact(&enclosing),
        Err(Error::LengthLimit {
            length: (MAX_LEDGER_PROOF_BYTES + 1) as u64,
            max: MAX_LEDGER_PROOF_BYTES
        })
    );
    assert!(nacre_codec::decode_exact::<LedgerProof>(&enclosing).is_err());
    let mut reader = Reader::new(&enclosing);
    assert_eq!(LedgerProof::decode(&mut reader).unwrap(), proof);
    assert_eq!(reader.remaining(), enclosing.len() - encoded.len());
}

const STATE_START: usize = 2 + 32;
const LEAF_START: usize = STATE_START + 131;

fn verify_balance_proof(
    wire: &[u8],
    header: &AuthenticatedHeader,
    key: &LedgerKey,
) -> Result<Option<LedgerLeaf>, Error> {
    nacre_state::verify_balance_proof(
        wire,
        header,
        &key.state_key(),
        |r| SettlementState::decode(r).map(|_| ()),
        |derived, r| LedgerLeaf::decode_proven(key, derived, r),
    )
}

fn checked_header(history: &balance::HistoryVector) -> AuthenticatedHeader {
    if history.name == "genesis" {
        AuthenticatedHeader::from_checked_genesis(hash(history.block), hash(history.state_id))
    } else {
        AuthenticatedHeader::from_checked_block(hash(history.block), hash(history.state_id))
    }
}

fn balance_wire(history: &balance::HistoryVector, path: &balance::PathVector) -> Vec<u8> {
    [
        vec![2, 0],
        hex(history.block),
        hex(history.state),
        hex(path.wire),
    ]
    .concat()
}

#[test]
fn independently_generated_work_chain_histories() {
    let mut counts = Vec::new();
    for history in balance::HISTORIES {
        let state = hex(history.state);
        let header = checked_header(history);
        assert_eq!(state.len(), 131);
        assert_eq!(&state[..2], &[2, 0]);
        assert_eq!(h(HashContext::State, &state), hash(history.state_id));
        let mut tree = StateTree::new();
        let mut credits = 0u128;
        for path in history.paths {
            let typed_key = LedgerKey::from_parts(path.space, &hex(path.subject)).unwrap();
            let key = typed_key.state_key();
            let proof = LedgerProof::decode_exact(&hex(path.wire)).unwrap();
            assert_eq!(proof.key(), &key);
            if let Some(bytes) = proof.value() {
                let leaf = LedgerLeaf::decode_exact_for(&typed_key, bytes).unwrap();
                if let LedgerLeaf::ImmatureCredit(credit) = &leaf {
                    credits = credits.checked_add(credit.amount).unwrap();
                }
                assert_eq!(leaf.encoded_len(), bytes.len());
                tree.insert(key, leaf.encode_for(&typed_key).unwrap());
            }
        }
        assert_eq!(tree.root(), state[2..34]);
        assert_eq!(
            credits,
            SettlementState::decode_exact(&state).unwrap().supply
        );
        for path in history.paths {
            let typed_key = LedgerKey::from_parts(path.space, &hex(path.subject)).unwrap();
            let key = typed_key.state_key();
            let wire = balance_wire(history, path);
            let expected = tree.get(&key).map(<[u8]>::to_vec);
            let ledger_proof = tree.prove_ledger(&key).unwrap();
            assert_eq!(ledger_proof.encode_to_vec(), wire[LEAF_START..]);
            assert_eq!(
                LedgerProof::decode_exact(&wire[LEAF_START..]).unwrap(),
                ledger_proof
            );
            let value = ledger_proof
                .verify(&tree.root(), &key, |key, r| {
                    LedgerLeaf::decode_proven(&typed_key, key, r)
                })
                .unwrap();
            assert_eq!(value.map(|leaf| leaf.encode_to_vec()), expected);
            let value = verify_balance_proof(&wire, &header, &typed_key).unwrap();
            assert_eq!(
                nacre_ledger::verify_balance_proof(&wire, &header, &typed_key).unwrap(),
                value
            );
            assert_eq!(
                value.map(|leaf| leaf.encode_to_vec()),
                expected,
                "{} space {}",
                history.name,
                path.space
            );
        }
        counts.push(history.paths.len());
    }
    assert_eq!(counts, [1, 58, 115, 112]);
}

#[test]
fn balance_binds_the_branch_query_and_complete_state() {
    let history = &balance::HISTORIES[2];
    let nearby = &balance::HISTORIES[3];
    let header = checked_header(history);
    let path = history.paths.last().unwrap(); // Absent account, derived from external request.
    let subject = hex(path.subject);
    let key = LedgerKey::from_parts(path.space, &subject).unwrap();
    let wire = balance_wire(history, path);
    assert_eq!(verify_balance_proof(&wire, &header, &key).unwrap(), None);
    assert!(verify_balance_proof(&wire, &checked_header(nearby), &key).is_err());
    let mut wrong_branch = wire.clone();
    wrong_branch[2..34].copy_from_slice(&hash(nearby.block));
    assert!(verify_balance_proof(&wrong_branch, &header, &key).is_err());
    let mut wrong_account = subject.clone();
    wrong_account[0] ^= 1;
    assert!(
        verify_balance_proof(
            &wire,
            &header,
            &LedgerKey::from_parts(1, &wrong_account).unwrap()
        )
        .is_err()
    );

    let mut changed_state = wire.clone();
    changed_state[68] ^= 1; // minimum, outside ledger root
    assert_eq!(changed_state[36..68], wire[36..68]);
    assert_eq!(
        verify_balance_proof(&changed_state, &header, &key),
        Err(Error::InvalidValue("balance proof State commitment"))
    );

    // A real ledger root from the competing branch at the same height
    // cannot substitute for either the selected ledger or the whole State.
    let other_root: Hash = hex(nearby.state)[2..34].try_into().unwrap();
    let mut other_state = wire.clone();
    other_state[36..68].copy_from_slice(&other_root);
    assert_eq!(
        verify_balance_proof(&other_state, &header, &key),
        Err(Error::InvalidValue("balance proof State commitment"))
    );
    // Even when a test header authenticates that modified State, the old
    // leaf path must fail against the ledger root committed by that State.
    let modified_header = AuthenticatedHeader::from_checked_block(
        hash(history.block),
        h(HashContext::State, &other_state[STATE_START..LEAF_START]),
    );
    assert_eq!(
        verify_balance_proof(&other_state, &modified_header, &key),
        Err(Error::InvalidValue("ledger proof path"))
    );
    let root_only = AuthenticatedHeader::from_checked_block(hash(history.block), other_root);
    assert!(verify_balance_proof(&wire, &root_only, &key).is_err());

    // A proof must never pass attacker-supplied State or leaf bytes to
    // either typed decoder before checking the header commitments.
    for bad in [wrong_branch, changed_state] {
        assert!(
            nacre_state::verify_balance_proof::<()>(
                &bad,
                &header,
                &key.state_key(),
                |_| panic!("unverified State"),
                |_, _| panic!("unverified leaf"),
            )
            .is_err()
        );
    }
}

#[test]
fn balance_requires_both_v2_versions_a_canonical_tail_and_a_v1_leaf() {
    let history = &balance::HISTORIES[1];
    let path = &history.paths[0];
    let wire = balance_wire(history, path);
    let key = LedgerKey::from_parts(path.space, &hex(path.subject)).unwrap();
    let header = checked_header(history);
    assert!(
        verify_balance_proof(&wire, &header, &key)
            .unwrap()
            .is_some()
    );
    // Simulate a header committing even to the malformed State. A
    // permissive callback must not bypass either wire check.
    let check_state = |bytes: &[u8], expected: Error| {
        let header = AuthenticatedHeader::from_checked_block(
            hash(history.block),
            h(HashContext::State, &bytes[STATE_START..LEAF_START]),
        );
        assert_eq!(
            verify_balance_proof(bytes, &header, &key),
            Err(expected.clone())
        );
        assert_eq!(
            nacre_state::verify_balance_proof(
                bytes,
                &header,
                &key.state_key(),
                |r| r.take(131).map(|_| ()),
                |derived, r| LedgerLeaf::decode_proven(&key, derived, r),
            ),
            Err(expected),
        );
    };
    let mut bad_tail = wire.clone();
    bad_tail[STATE_START + 82] = 2;
    check_state(&bad_tail, Error::InvalidBool(2));
    for actual in [0u16, 1, 3, 0x102] {
        let error = Error::UnsupportedVersion {
            expected: 2,
            actual,
        };
        let mut bad_outer = wire.clone();
        bad_outer[..2].copy_from_slice(&actual.to_le_bytes());
        assert_eq!(
            verify_balance_proof(&bad_outer, &header, &key),
            Err(error.clone())
        );

        let mut bad_state = wire.clone();
        bad_state[STATE_START..STATE_START + 2].copy_from_slice(&actual.to_le_bytes());
        check_state(&bad_state, error);
    }
    let mut bad_leaf = wire.clone();
    bad_leaf[LEAF_START] = 2;
    assert_eq!(
        verify_balance_proof(&bad_leaf, &header, &key),
        Err(Error::UnsupportedVersion {
            expected: 1,
            actual: 2
        }),
    );
    let mut held_tips = wire.clone();
    held_tips.splice(STATE_START + 99..STATE_START + 99, [0; 16]);
    assert!(verify_balance_proof(&held_tips, &header, &key).is_err());
    assert_eq!(
        nacre_state::verify_balance_proof(
            &wire,
            &header,
            &key.state_key(),
            |_| Ok(()),
            |derived, r| LedgerLeaf::decode_proven(&key, derived, r),
        ),
        Err(Error::TrailingBytes(131))
    );
    assert!(verify_balance_proof(&wire[..wire.len() - 1], &header, &key).is_err());
    assert!(verify_balance_proof(&wire[2..], &header, &key).is_err());
    assert!(verify_balance_proof(&[wire.as_slice(), &[0]].concat(), &header, &key).is_err());
    let mut overlong = wire;
    overlong.resize(LEAF_START + MAX_LEDGER_PROOF_BYTES + 1, 0);
    assert_eq!(
        verify_balance_proof(&overlong, &header, &key),
        Err(Error::LengthLimit {
            length: overlong.len() as u64,
            max: LEAF_START + MAX_LEDGER_PROOF_BYTES
        })
    );
}

#[test]
fn balance_rejects_wrong_leaf_envelope_even_under_matching_commitment() {
    // Class E space 17 encodes v and positive u128, with no class D deposit
    // prefix. Authenticate each invalid value in a synthetic State so the
    // canonical leaf callback is directly exercised.
    let subject = [101u64.to_le_bytes().as_slice(), &[0x12; 32]].concat();
    let typed_key = LedgerKey::from_parts(17, &subject).unwrap();
    let key = typed_key.state_key();
    let valid = [vec![1, 0], 7u128.to_le_bytes().to_vec()].concat();
    let class_d = [
        vec![1, 0],
        vec![0x12; 32],
        1u128.to_le_bytes().to_vec(),
        1u128.to_le_bytes().to_vec(),
        7u128.to_le_bytes().to_vec(),
    ]
    .concat();
    let mut wrong_version = valid.clone();
    wrong_version[0] = 2;
    let zero_amount = [vec![1, 0], vec![0; 16]].concat();
    let trailing = [valid.clone(), vec![0]].concat();
    for (value, accepted) in [
        (valid, true),
        (class_d, false),
        (wrong_version, false),
        (zero_amount, false),
        (trailing, false),
    ] {
        let mut tree = StateTree::new();
        tree.insert(key, value.clone());
        let mut state = hex(balance::HISTORIES[0].state);
        state[2..34].copy_from_slice(&tree.root());
        let block = [9; 32];
        let header = AuthenticatedHeader::from_checked_block(block, h(HashContext::State, &state));
        let leaf = tree.prove_ledger(&key).unwrap();
        let wire = [vec![2, 0], block.to_vec(), state, leaf.encode_to_vec()].concat();
        let result = verify_balance_proof(&wire, &header, &typed_key);
        if accepted {
            assert_eq!(
                result.unwrap().map(|leaf| leaf.encode_to_vec()),
                Some(value)
            );
        } else {
            assert!(result.is_err());
        }
    }
}

#[test]
fn balance_requires_v2_in_bounty_and_accepted_commit_spaces() {
    let owner = [7; 32];
    let bounty = LedgerLeaf::Bounty(Box::new(BountyRecord {
        depositor: owner,
        rate: 1,
        // 08 §2.1 key and declared value, including two tag and gain slots.
        deposit: 589,
        creator: owner,
        terms: BountyTerms {
            amount: 10,
            test_commitment: [8; 32],
            test_cost_units: 1,
            min_gain: 1,
            open_until: 5,
            reveal_by: 6,
        },
        tags: List::new(vec![]).unwrap(),
        revealed: false,
        gains: List::new(vec![]).unwrap(),
    }));
    let commit = LedgerLeaf::AcceptedCommit(AcceptedCommit {
        height: 5,
        accepted_position: 511,
        author: owner,
        gain: 1,
        bounty: None,
    });
    for (typed_key, leaf) in [
        (LedgerKey::Bounty([1; 32]), bounty),
        (LedgerKey::AcceptedCommit([2; 32]), commit),
    ] {
        let key = typed_key.state_key();
        let valid = leaf.encode_for(&typed_key).unwrap();
        assert_eq!(&valid[..2], &[2, 0]);
        for actual in [0u16, 1, 2, 3, 0x102] {
            let mut value = valid.clone();
            value[..2].copy_from_slice(&actual.to_le_bytes());
            let mut tree = StateTree::new();
            tree.insert(key, value);
            let proof = tree.prove_ledger(&key).unwrap();
            let mut state = hex(balance::HISTORIES[0].state);
            state[2..34].copy_from_slice(&tree.root());
            let block = [9; 32];
            let header =
                AuthenticatedHeader::from_checked_block(block, h(HashContext::State, &state));
            let wire = [vec![2, 0], block.to_vec(), state, proof.encode_to_vec()].concat();
            let expected = if actual == 2 {
                Ok(Some(leaf.clone()))
            } else {
                Err(Error::UnsupportedVersion {
                    expected: 2,
                    actual,
                })
            };
            assert_eq!(verify_balance_proof(&wire, &header, &typed_key), expected);
        }
    }
}
