use nacre_codec::{Decode, Encode, Error, Hash, HashContext, List, Reader, h};
use nacre_ledger::{
    AcceptedCommit, Account, AuthRule, BlockFact, DueEvent, DueSubject, ImmatureCredit, LedgerKey,
    LedgerLeaf, PendingRecovery, ProviderVerdict, PublicKey, WeightedKey,
};
use nacre_state::{MAX_VALUE_BYTES, state_key};

fn assert_leaf(key: LedgerKey, leaf: LedgerLeaf, expected: &[u8]) {
    assert_eq!(leaf.space(), key.space());
    let encoded = leaf.encode_for(&key).unwrap();
    assert_eq!(encoded, expected);
    assert_eq!(leaf.encoded_len(), expected.len());
    assert_eq!(leaf.declared_len(), expected.len());
    assert_eq!(leaf.write_len(), expected.len() + 32);
    assert_eq!(LedgerLeaf::decode_exact_for(&key, expected).unwrap(), leaf);
    let joined = [expected, &[0xab, 0xcd]].concat();
    let mut reader = Reader::new(&joined);
    assert_eq!(LedgerLeaf::decode_for(&key, &mut reader).unwrap(), leaf);
    assert_eq!(reader.remaining_bytes(), &[0xab, 0xcd]);
    assert!(LedgerLeaf::decode_exact_for(&key, &joined).is_err());
    let mut wrong_version = encoded.clone();
    wrong_version[0] += 1;
    assert_eq!(
        LedgerLeaf::decode_exact_for(&key, &wrong_version),
        Err(Error::UnsupportedVersion {
            expected: u16::from(encoded[0]),
            actual: u16::from(wrong_version[0]),
        })
    );
    assert!(LedgerLeaf::decode_exact_for(&key, &expected[..expected.len() - 1]).is_err());
    let class_d = [&expected[..2], &[0; 64], &expected[2..]].concat();
    assert!(LedgerLeaf::decode_exact_for(&key, &class_d).is_err());
}

fn hybrid(fill: u8) -> PublicKey {
    PublicKey::Hybrid {
        ml_dsa_65: [fill; 1952],
        ed25519: [2; 32],
    }
}

fn slh(fill: u8) -> PublicKey {
    PublicKey::HybridSlh {
        slh_dsa_shake_128s: [fill; 32],
        ed25519: [4; 32],
    }
}

fn threshold(keys: Vec<(PublicKey, u16)>, threshold: u16) -> AuthRule {
    AuthRule::Threshold {
        threshold,
        keys: List::new(
            keys.into_iter()
                .map(|(key, weight)| WeightedKey {
                    key: Box::new(key),
                    weight,
                })
                .collect(),
        )
        .unwrap(),
    }
}

#[test]
fn exact_keys_and_reject_unimplemented_spaces() {
    let account = [0x12; 32];
    let unlock = 0x0102_0304_0506_0708u64;
    let credit = LedgerKey::ImmatureCredit { unlock, account };
    let credit_id = [unlock.to_le_bytes().as_slice(), &account].concat();
    let credit_digest = state_key(17, &credit_id);
    let due_id = [unlock.to_le_bytes().as_slice(), &[17], &credit_digest].concat();
    let asset = [0x34; 32];
    let verdict = LedgerKey::ProviderVerdict(asset);
    let verdict_due = [
        unlock.to_le_bytes().as_slice(),
        &[20],
        &state_key(20, &asset),
    ]
    .concat();
    let keys = [
        (LedgerKey::Account(account), 1, account.to_vec()),
        (
            LedgerKey::AssetBalance { account, asset },
            2,
            [account, asset].concat(),
        ),
        (LedgerKey::Lock(account), 4, account.to_vec()),
        (LedgerKey::Escrow(account), 5, account.to_vec()),
        (LedgerKey::Stream(account), 6, account.to_vec()),
        (LedgerKey::Bounty(account), 7, account.to_vec()),
        (LedgerKey::Stake(account), 8, account.to_vec()),
        (LedgerKey::Name(account), 9, account.to_vec()),
        (LedgerKey::Asset(account), 10, account.to_vec()),
        (
            LedgerKey::UniqueItem { asset, item: 7 },
            11,
            [asset.as_slice(), &7u64.to_le_bytes()].concat(),
        ),
        (LedgerKey::Tab(account), 12, account.to_vec()),
        (LedgerKey::Provider(account), 16, account.to_vec()),
        (LedgerKey::Schedule(account), 18, account.to_vec()),
        (LedgerKey::BountyFact(account), 24, account.to_vec()),
        (LedgerKey::MiningGrant(account), 26, account.to_vec()),
        (
            LedgerKey::Session { account, key_id: 7 },
            3,
            [account.as_slice(), &7u32.to_le_bytes()].concat(),
        ),
        (credit, 17, credit_id),
        (credit.due_key(unlock).unwrap(), 21, due_id),
        (verdict, 20, asset.to_vec()),
        (verdict.due_key(unlock).unwrap(), 21, verdict_due),
        (LedgerKey::AcceptedCommit(account), 22, account.to_vec()),
        (
            LedgerKey::BlockFact { height: 42 },
            23,
            42u64.to_le_bytes().to_vec(),
        ),
    ];
    for (key, space, id) in keys {
        let expected = [&[space], id.as_slice()].concat();
        assert_eq!(key.encode_to_vec(), expected);
        assert_eq!(key.encoded_len(), expected.len());
        assert_eq!(key.state_key(), state_key(space, &id));
        assert_eq!(LedgerKey::from_parts(space, &id).unwrap(), key);
        assert_eq!(LedgerKey::decode_exact(&expected).unwrap(), key);
        assert!(LedgerKey::from_parts(space, &id[..id.len() - 1]).is_err());
        assert!(LedgerKey::from_parts(space, &[id, vec![0]].concat()).is_err());
    }
    assert_ne!(
        LedgerKey::Account(account).state_key(),
        LedgerKey::AcceptedCommit(account).state_key()
    );
    assert!(LedgerKey::from_parts(19, &42u64.to_le_bytes()).is_err());
    assert!(DueSubject::decode_exact(&[19]).is_err());
    assert!(credit.due_key(unlock + 1).is_err());
    assert!(LedgerKey::Account(account).due_key(unlock).is_err());
    for space in 0..=u8::MAX {
        // Spaces 27, 32, 34, 36 and 39 have IDs other than one Hash.
        if !matches!(
            space,
            1..=12 | 15..=18 | 20..=24 | 26 | 28..=31 | 33 | 35 | 37 | 38
        ) {
            assert!(
                LedgerKey::from_parts(space, &[0; 32]).is_err(),
                "space {space}"
            );
        }
        if !matches!(space, 15 | 17 | 20 | 26 | 27 | 29 | 30) {
            let id = [unlock.to_le_bytes().as_slice(), &[space], &credit_digest].concat();
            assert!(
                LedgerKey::from_parts(21, &id).is_err(),
                "due subject {space}"
            );
        }
    }
}

#[test]
fn account_wire_and_length_vectors() {
    let key = LedgerKey::Account([7; 32]);
    let leaf = LedgerLeaf::Account(Box::new(Account::with_balance(157406)));
    let wire = [&[1, 0, 0], 157406u128.to_le_bytes().as_slice(), &[0; 206]].concat();
    assert_eq!(wire.len(), 225);
    assert_leaf(key, leaf, &wire);

    // Python Account.encode with Single(Hybrid), balance 123, lanes 0..15.
    let mut account = Account::with_balance(123);
    account.auth = Some(AuthRule::Single(Box::new(hybrid(1))));
    account.lanes = std::array::from_fn(|index| index as u64);
    let mut wire = vec![1, 0, 1, 0, 0];
    wire.extend_from_slice(&[1; 1952]);
    wire.extend_from_slice(&[2; 32]);
    wire.extend_from_slice(&123u128.to_le_bytes());
    wire.extend_from_slice(&[0; 16]);
    for lane in 0..16u64 {
        wire.extend_from_slice(&lane.to_le_bytes());
    }
    wire.extend_from_slice(&[0; 4 + 8 + 1 + 1 + 48]);
    assert_eq!(wire.len(), 2211);
    assert_eq!(
        h(HashContext::StateValue, &wire),
        parse_hash("0c1444a389506d05dc7f231b6af0bc3d5019a0ff70a56f44ff135ae901e1b4dc")
    );
    assert_leaf(key, LedgerLeaf::Account(Box::new(account.clone())), &wire);

    // 08 §3 sizes, exact embedded child tags and all nonzero mutable fields.
    let primary = threshold((1..=3).map(|fill| (slh(fill), 1)).collect(), 3);
    let recovery = threshold((1..=3).map(|fill| (hybrid(fill), 1)).collect(), 3);
    assert_eq!(primary.encoded_len(), 205);
    assert_eq!(recovery.encoded_len(), 5965);
    let wrapped = AuthRule::Recovery {
        primary: Box::new(primary),
        recovery: Box::new(recovery),
        delay: 100,
    };
    assert_eq!(wrapped.encoded_len(), 6175);
    assert_eq!(wrapped.encode_to_vec().len(), 6175);
    assert_eq!(
        AuthRule::decode_exact(&wrapped.encode_to_vec()).unwrap(),
        wrapped
    );
    let pending = PendingRecovery {
        new_auth: wrapped,
        finish: 9876,
    };
    account.locked_deposit = 99_999;
    account.session_key_next_id = 32;
    account.auth_epoch = 5432;
    account.session_count = 3;
    account.pending_recovery = Some(pending.clone());
    account.auth_rate = 7;
    account.auth_deposit = 0;
    account.pending_deposit = 43_281;
    let mut wire = wire[..2 + 1 + 1986 + 16].to_vec();
    wire.extend_from_slice(&account.locked_deposit.to_le_bytes());
    for lane in account.lanes {
        wire.extend_from_slice(&lane.to_le_bytes());
    }
    wire.extend_from_slice(&account.session_key_next_id.to_le_bytes());
    wire.extend_from_slice(&account.auth_epoch.to_le_bytes());
    wire.extend_from_slice(&[account.session_count, 1]);
    wire.extend_from_slice(&pending.new_auth.encode_to_vec());
    wire.extend_from_slice(&pending.finish.to_le_bytes());
    wire.extend_from_slice(&account.auth_rate.to_le_bytes());
    wire.extend_from_slice(&account.auth_deposit.to_le_bytes());
    wire.extend_from_slice(&account.pending_deposit.to_le_bytes());
    assert_eq!(wire.len(), 2211 + 6175 + 8);
    assert_leaf(key, LedgerLeaf::Account(Box::new(account)), &wire);
}

fn parse_hash(text: &str) -> Hash {
    nacre_replay::parse_hash(text).unwrap()
}

#[test]
fn exact_credit_event_and_fact_envelopes() {
    let recipient = [9; 32];
    let credit_key = LedgerKey::ImmatureCredit {
        unlock: 103,
        account: recipient,
    };
    let amount = u128::MAX;
    let credit = LedgerLeaf::ImmatureCredit(ImmatureCredit { amount });
    assert_leaf(
        credit_key,
        credit.clone(),
        &[&[1, 0], amount.to_le_bytes().as_slice()].concat(),
    );
    let event_key = credit_key.due_key(103).unwrap();
    let event = LedgerLeaf::Due(DueEvent::Mature { amount, recipient });
    assert_leaf(
        event_key,
        event,
        &[&[1, 0, 0], amount.to_le_bytes().as_slice(), &recipient].concat(),
    );
    assert!(credit.encode_for(&event_key).is_err());
    assert!(LedgerLeaf::decode_exact_for(&event_key, &credit.encode_to_vec()).is_err());

    let reserved = [&[1, 0, 1], amount.to_le_bytes().as_slice(), &recipient].concat();
    assert!(LedgerLeaf::decode_exact_for(&event_key, &reserved).is_err());
    let principal = nacre_rules::PROPOSAL_PRINCIPAL;
    // Proposal events carry the full outstanding principal.
    for (subject_space, tag, event, amount, recipient) in [
        (
            DueSubject::Verdict,
            2,
            DueEvent::ExpireVerdict {
                amount: 0,
                recipient: [0; 32],
            },
            0,
            [0; 32],
        ),
        (
            DueSubject::Proposal,
            3,
            DueEvent::RefundProposal {
                amount: principal,
                recipient,
            },
            principal,
            recipient,
        ),
        (
            DueSubject::Proposal,
            4,
            DueEvent::BurnProposal {
                amount: principal,
                recipient: [0; 32],
            },
            principal,
            [0; 32],
        ),
    ] {
        let key = LedgerKey::Due {
            due: 113,
            subject_space,
            subject_key: [6; 32],
        };
        assert_leaf(
            key,
            LedgerLeaf::Due(event),
            &[&[1, 0, tag], amount.to_le_bytes().as_slice(), &recipient].concat(),
        );
    }
    let verdict = ProviderVerdict {
        filing: 96,
        stake: [3; 32],
        reporter: recipient,
        violation: true,
        reward: 50_000_000_000,
        burned: 50_000_000_001,
    };
    let wire = [
        &[1, 0],
        verdict.filing.to_le_bytes().as_slice(),
        &verdict.stake,
        &recipient,
        &[1],
        &verdict.reward.to_le_bytes(),
        &verdict.burned.to_le_bytes(),
    ]
    .concat();
    assert_leaf(
        LedgerKey::ProviderVerdict([6; 32]),
        LedgerLeaf::ProviderVerdict(verdict),
        &wire,
    );
    let commit_key = LedgerKey::AcceptedCommit([8; 32]);
    for bounty in [None, Some([5; 32])] {
        let commit = AcceptedCommit {
            height: 100,
            accepted_position: 7,
            author: recipient,
            gain: 4300,
            bounty,
        };
        let mut wire = vec![2, 0];
        wire.extend_from_slice(&100u64.to_le_bytes());
        wire.extend_from_slice(&7u64.to_le_bytes());
        wire.extend_from_slice(&recipient);
        wire.extend_from_slice(&4300u64.to_le_bytes());
        match bounty {
            Some(id) => {
                wire.push(1);
                wire.extend_from_slice(&id);
            }
            None => wire.push(0),
        }
        assert_leaf(commit_key, LedgerLeaf::AcceptedCommit(commit), &wire);
    }
    assert_leaf(
        LedgerKey::BlockFact { height: 100 },
        LedgerLeaf::BlockFact(BlockFact {
            gain: 4300,
            model: recipient,
        }),
        &[&[1, 0], 4300u64.to_le_bytes().as_slice(), &recipient].concat(),
    );
}

#[test]
fn malformed_leaf_and_authorization_encodings() {
    let key = LedgerKey::ImmatureCredit {
        unlock: 103,
        account: [1; 32],
    };
    let valid = LedgerLeaf::ImmatureCredit(ImmatureCredit { amount: 1 });
    let wire = valid.encode_to_vec();
    for end in 0..wire.len() {
        assert!(LedgerLeaf::decode_exact_for(&key, &wire[..end]).is_err());
    }
    assert!(
        LedgerLeaf::ImmatureCredit(ImmatureCredit { amount: 0 })
            .encode_for(&key)
            .is_err()
    );
    let oversized = vec![0; MAX_VALUE_BYTES + 1];
    assert!(matches!(
        LedgerLeaf::decode_exact_for(&key, &oversized),
        Err(Error::LengthLimit { .. })
    ));
    assert!(LedgerLeaf::decode_proven(&key, &[0; 32], &mut Reader::new(&wire)).is_err());
    let index = key.due_key(103).unwrap();
    assert!(
        LedgerLeaf::Due(DueEvent::Mature {
            amount: 1,
            recipient: [2; 32]
        })
        .encode_for(&index)
        .is_err()
    );
    let malformed_due = LedgerKey::Due {
        due: 103,
        subject_space: DueSubject::Verdict,
        subject_key: [3; 32],
    };
    for (amount, recipient) in [(1, [0; 32]), (0, [1; 32])] {
        assert!(
            LedgerLeaf::Due(DueEvent::ExpireVerdict { amount, recipient })
                .encode_for(&malformed_due)
                .is_err()
        );
    }
    let mut unknown_event = vec![1, 0, 5];
    unknown_event.extend_from_slice(&[0; 48]);
    assert!(LedgerLeaf::decode_exact_for(&index, &unknown_event).is_err());

    let passkey = PublicKey::Passkey { p256: [2; 33] };
    for invalid in [
        AuthRule::Single(Box::new(passkey.clone())),
        threshold(vec![], 1),
        threshold(vec![(hybrid(1), 0)], 1),
        threshold(vec![(hybrid(1), 1)], 2),
        threshold(vec![(hybrid(1), 1), (hybrid(1), 2)], 1),
        threshold(vec![(slh(1), 1), (hybrid(1), 2)], 1),
        threshold(vec![(passkey.clone(), 2)], 2),
        threshold(vec![(hybrid(1), 1), (passkey.clone(), 2)], 2),
        AuthRule::Recovery {
            primary: Box::new(AuthRule::Single(Box::new(hybrid(1)))),
            recovery: Box::new(AuthRule::Single(Box::new(slh(1)))),
            delay: 0,
        },
    ] {
        assert!(invalid.validate().is_err());
        assert!(AuthRule::decode_exact(&invalid.encode_to_vec()).is_err());
        let leaf = LedgerLeaf::Account(Box::new(Account {
            auth: Some(invalid),
            ..Account::default()
        }));
        assert!(leaf.encode_for(&LedgerKey::Account([1; 32])).is_err());
    }
    let valid = threshold(vec![(hybrid(1), 1), (passkey.clone(), 1)], 2);
    assert_eq!(
        AuthRule::decode_exact(&valid.encode_to_vec()).unwrap(),
        valid
    );
    assert!(AuthRule::decode_exact(&[2, 2]).is_err());
    assert!(AuthRule::decode_exact(&[3; 33]).is_err());
    assert!(AuthRule::decode_exact(&[1, 1, 0, 4]).is_err());
    let wire = valid.encode_to_vec();
    let nonminimal = [&wire[..3], &[0x82, 0], &wire[4..]].concat();
    assert_eq!(
        AuthRule::decode_exact(&nonminimal),
        Err(Error::NonMinimalVarint)
    );
}

#[test]
fn proposal_state_key_accepts_space_fifteen() {
    use nacre_codec::{HashContext, h};
    use nacre_ledger::LedgerKey;

    let id = [1; 32];
    let mut raw = vec![15];
    raw.extend_from_slice(&id);
    let key = LedgerKey::from_parts(15, &id).expect("proposal key");
    assert_eq!(key.state_key(), h(HashContext::StateKey, &raw));
}
