use std::collections::BTreeMap;

use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Reader, h, h_fixture_unchecked};
use nacre_crypto::{HybridSecretKey, Key, Net, Sig, SigningMessage, SigningPurpose::*};
use nacre_ledger::{
    Account, AuthRule, AuthorityContent, AuthorityPolicy, Ledger, LedgerKey, LedgerLeaf, Proof,
    Signer, TrainingAttempt, verify_commitment, verify_reveal,
};
use nacre_replay::parse_hash;
use nacre_rules::{
    ParameterTable,
    admission::{
        AdmissionError, CommitmentCore, EnrollmentContext, LandingContext, LiveRegistrations,
        RegistrationCandidate, RegistrationLedger, RegistrationParameters, RegistrationStart,
        ResourceCharge, admit_prefix_for, enroll_block_for, stamp_passes,
    },
    trials::{
        RevealBinding, RevealCore, TrainingContext, TrainingVersion, TrialDraw, TrialError,
        TrialParameters, hiding_preimage_for, registration_order_for,
    },
};

const PAYLOAD: Hash = [12; 32];
const SALT: Hash = [13; 32];
const DRAW: Hash = [14; 32];
const SEED: Hash = [15; 32];

fn setup(
    version: TrainingVersion,
    start: u64,
) -> (TrainingAttempt, TrainingContext, AuthorityPolicy) {
    let table = match version {
        TrainingVersion::Prepared => ParameterTable::default(),
        TrainingVersion::Active => ParameterTable::active(),
    };
    let policy = AuthorityPolicy::from_table(&table).unwrap();
    assert_eq!(policy.training_version, version);
    let net = Net::new(4, 2).unwrap();
    (
        TrainingAttempt {
            net,
            anchor: [3; 32],
            start,
            trial: 0,
        },
        TrainingContext {
            net: (4, 2),
            anchor: [3; 32],
            start,
            trial: 0,
        },
        policy,
    )
}

fn domain(version: TrainingVersion, context: TrainingContext) -> Vec<u8> {
    [
        version.wire_version().to_le_bytes().as_slice(),
        &context.net.0.to_le_bytes(),
        &context.net.1.to_le_bytes(),
        &context.anchor,
        &context.start.to_le_bytes(),
        &context.trial.to_le_bytes(),
    ]
    .concat()
}

fn rule(key: &HybridSecretKey) -> AuthRule {
    AuthRule::Single(Box::new(key.public_key().unwrap()))
}

fn account(rule: &AuthRule) -> Hash {
    h_fixture_unchecked("account", &rule.encode_to_vec())
}

fn install(ledger: &mut Ledger, id: Hash, balance: u128, auth: AuthRule) {
    let mut account = Account::with_balance(balance);
    account.auth = Some(auth);
    ledger
        .insert(
            LedgerKey::Account(id),
            LedgerLeaf::Account(Box::new(account)),
        )
        .unwrap();
}

fn authority(
    key: &HybridSecretKey,
    message: &SigningMessage,
    initial: Option<AuthRule>,
    signer: Signer,
) -> AuthorityContent {
    AuthorityContent {
        signer,
        initial,
        proof: Proof::new(vec![key.sign(message).unwrap()]).unwrap(),
    }
}

fn message(
    net: Net,
    purpose: nacre_crypto::SigningPurpose,
    version: TrainingVersion,
    core: &[u8],
    tag: &str,
) -> SigningMessage {
    let m = SigningMessage::from_core_version(net, purpose, version.wire_version(), core).unwrap();
    let name = purpose.as_str();
    let expected = [
        b"NACRE\x01".as_slice(),
        &net.network_id().to_le_bytes(),
        &net.fork_id().to_le_bytes(),
        &[name.len() as u8],
        name.as_bytes(),
        &h_fixture_unchecked(tag, core),
    ]
    .concat();
    assert_eq!(m.as_bytes(), expected);
    assert_eq!(m.context(), format!("nacre/v1/{name}").as_bytes());
    m
}

fn commitment(
    version: TrainingVersion,
    context: TrainingContext,
    author: Hash,
    payer: Hash,
    declaration: &[u8],
    fee: u128,
) -> CommitmentCore<'_> {
    let hide = [
        domain(version, context).as_slice(),
        &author,
        &SALT,
        &PAYLOAD,
    ]
    .concat();
    assert_eq!(
        hide,
        hiding_preimage_for(context, author, SALT, PAYLOAD, version)
    );
    CommitmentCore {
        context,
        rules: [4; 32],
        pool: [5; 32],
        author,
        payer,
        hidden: h_fixture_unchecked("commit-hide", &hide),
        bounty: None,
        expected: None,
        declaration,
        fee,
        stamp: 0,
    }
}

fn opening(context: TrainingContext, commit: Hash, author: Hash) -> RevealCore {
    RevealCore {
        context,
        commit,
        author,
        draw: DRAW,
        salt: SALT,
        payload: PAYLOAD,
        length: 76,
        signals: 1,
    }
}

#[test]
fn signed_round_trip_and_live_master_proofs_in_both_columns() {
    let key = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let payer_key = HybridSecretKey::from_seeds(&[3; 32], &[4; 32]).unwrap();
    let author = account(&rule(&key));
    let payer = account(&rule(&payer_key));
    let mut parent = Ledger::new();
    install(&mut parent, author, 0, rule(&key));
    install(&mut parent, payer, 1100, rule(&payer_key));
    let parent_root = parent.root();
    for version in [TrainingVersion::Prepared, TrainingVersion::Active] {
        let (attempt, context, policy) = setup(version, 101);
        let mut declaration = vec![2, 0, 0];
        declaration.extend(100u64.to_le_bytes());
        declaration.extend([0, 0]);

        let mut terms = commitment(version, context, author, payer, &declaration, 1100);
        terms.bounty = Some([6; 32]);
        terms.expected = Some([7; 32]);
        terms.stamp = 256;
        let core = [
            domain(version, context).as_slice(),
            &terms.rules,
            &terms.pool,
            &author,
            &payer,
            &terms.hidden,
            &[1],
            &[6; 32],
            &[1],
            &[7; 32],
            &declaration,
            &1100u128.to_le_bytes(),
            &256u64.to_le_bytes(),
        ]
        .concat();
        assert_eq!(terms.wire_for(version), core);
        // Public digests reproduced by the independent Python reference.
        let expected = match version {
            TrainingVersion::Prepared => [
                "c64801211167ee67973c92d13093a7a31e6acbe5d6bda0ee6e987ed8acdbf02c",
                "29acd338f21408986ce2241ce7bc47993a9bfd90f5212f89def4c352ce2bcaa1",
                "f230dec22bfd2ae7228ad1f3c71f76e48c45afe11029ca37a2c4e4c5856c1c03",
                "ea9a46a58b33182640a98c461f95514906079115ad931274e3cb1a3b7469e986",
                "0bc80d51a0defde882ae4d9b64d5c9467d21ddd9650764b84124da56308cd4d7",
            ],
            TrainingVersion::Active => [
                "ab14e0ec56d0e5061d00bd623809669abc3a1b144b6bccea83d4ac78a68f57d1",
                "11fc9e6ec1c19e786ee4dce7808f8afe21c79bbbae1dc08ee20a76854cfd3a3c",
                "9a5d0e40c40fdc41daf5105f01c7b0831a146ed03148362a2ab70f1f038717e9",
                "6b6173d3c387f07e85cd3caa86f196e3aed64586712f22c642f859a1c3ba2259",
                "304b590e7bb530a191e3857950fb6dd5594625c71fd34ca934d14513e7ce11c4",
            ],
        };
        let core_id = h(HashContext::CommitCore, &core);
        assert_eq!(
            [
                terms.hidden,
                core_id,
                h(HashContext::CommitStamp, &core),
                registration_order_for(context, SEED, core_id, version),
                h(
                    HashContext::RevealCore,
                    &opening(context, [42; 32], author).wire_for(version)
                ),
            ],
            expected.map(|digest| parse_hash(digest).unwrap())
        );
        let sign = message(attempt.net, CommitSign, version, &core, "commit-core");
        let pay = message(attempt.net, CommitPay, version, &core, "commit-core");
        let author_auth = authority(&key, &sign, None, Signer::Master);
        let sponsor = authority(&payer_key, &pay, None, Signer::Master);
        let signed = [
            core.as_slice(),
            &author_auth.to_nbe(policy.caps).unwrap(),
            &[1],
            &sponsor.to_nbe(policy.caps).unwrap(),
        ]
        .concat();

        let mut reader = Reader::new(&signed);
        let parsed = CommitmentCore::decode_prefix_for::<Error>(&mut reader, version, |r| {
            assert_eq!(r.take(declaration.len())?, declaration);
            Ok(())
        })
        .unwrap();
        assert_eq!(parsed, terms);
        let a = AuthorityContent::read(&mut reader, policy.caps).unwrap();
        assert!(bool::decode(&mut reader).unwrap());
        let p = AuthorityContent::read(&mut reader, policy.caps).unwrap();
        assert_eq!(reader.remaining(), 0);
        assert_eq!(
            [
                parsed.wire_for(version),
                a.to_nbe(policy.caps).unwrap(),
                vec![1],
                p.to_nbe(policy.caps).unwrap()
            ]
            .concat(),
            signed
        );
        assert!(verify_commitment(&parent, attempt, &core, &a, None, policy).is_err());
        let commit = verify_commitment(&parent, attempt, &core, &a, Some(&p), policy).unwrap();
        assert_eq!(commit.id(), h_fixture_unchecked("commit", &signed));
        assert_eq!(
            (
                commit.author(),
                commit.payer(),
                commit.bounty(),
                commit.fee()
            ),
            (author, payer, terms.bounty, terms.fee)
        );

        let reveal = opening(context, commit.id(), author);
        let open_core = [
            domain(version, context).as_slice(),
            &commit.id(),
            &author,
            &DRAW,
            &SALT,
            &PAYLOAD,
            &76u64.to_le_bytes(),
            &1u32.to_le_bytes(),
        ]
        .concat();
        assert_eq!(reveal.wire_for(version), open_core);
        assert_eq!(&open_core[122..154], &DRAW);
        let open_message = message(attempt.net, RevealSign, version, &open_core, "reveal-core");
        let auth = authority(&key, &open_message, None, Signer::Master);
        let raw_reveal = [open_core.as_slice(), &auth.to_nbe(policy.caps).unwrap()].concat();
        assert_eq!(
            h(HashContext::Reveal, &raw_reveal),
            h_fixture_unchecked("reveal", &raw_reveal)
        );
        let mut reader = Reader::new(&raw_reveal);
        let parsed = RevealCore::decode_for(&mut reader, version).unwrap();
        let parsed_auth = AuthorityContent::read(&mut reader, policy.caps).unwrap();
        assert_eq!(reader.remaining(), 0);
        assert_eq!(parsed, reveal);
        let mut bad_authority = raw_reveal.clone();
        let authority_version_offset =
            raw_reveal.len() - auth.to_content(policy.caps).unwrap().len();
        bad_authority[authority_version_offset] = 2;
        let mut reader = Reader::new(&bad_authority);
        assert_eq!(
            RevealCore::decode_for(&mut reader, version).unwrap(),
            reveal
        );
        assert_eq!(
            AuthorityContent::read(&mut reader, policy.caps),
            Err(Error::UnsupportedVersion {
                expected: 1,
                actual: 2
            })
        );
        assert_eq!(
            [
                parsed.wire_for(version),
                parsed_auth.to_nbe(policy.caps).unwrap()
            ]
            .concat(),
            raw_reveal
        );

        let draw = TrialDraw {
            context,
            input_height: 105,
            input_block: [8; 32],
            seed: SEED,
            view: [9; 32],
            draw: DRAW,
        };
        let binding = RevealBinding {
            context,
            commit: commit.id(),
            author,
            hidden: terms.hidden,
            declaration_matches: true,
            actual_payload: PAYLOAD,
            actual_length: 76,
        };
        parsed.check_for(binding, draw, DRAW, version).unwrap();
        assert_eq!(
            RevealCore {
                salt: [11; 32],
                ..parsed
            }
            .check_for(binding, draw, DRAW, version),
            Err(TrialError::Opening)
        );
        assert_eq!(
            parsed.check_for(binding, draw, [0; 32], version),
            Err(TrialError::Draw)
        );

        let other = if version == TrainingVersion::Prepared {
            TrainingVersion::Active
        } else {
            TrainingVersion::Prepared
        };
        let other_core = terms.wire_for(other);
        let other_auth = authority(
            &key,
            &message(attempt.net, CommitSign, other, &other_core, "commit-core"),
            None,
            Signer::Master,
        );
        let other_sponsor = authority(
            &payer_key,
            &message(attempt.net, CommitPay, other, &other_core, "commit-core"),
            None,
            Signer::Master,
        );
        let other_signed = [
            other_core.as_slice(),
            &other_auth.to_nbe(policy.caps).unwrap(),
            &[1],
            &other_sponsor.to_nbe(policy.caps).unwrap(),
        ]
        .concat();
        assert_eq!(
            CommitmentCore::decode_prefix_for::<Error>(
                &mut Reader::new(&other_signed),
                version,
                |_| panic!("version must precede declaration")
            ),
            Err(Error::UnsupportedVersion {
                expected: version.wire_version(),
                actual: other.wire_version()
            }),
        );
        assert_eq!(
            verify_commitment(
                &parent,
                attempt,
                &other_core,
                &other_auth,
                Some(&other_sponsor),
                policy
            )
            .unwrap_err(),
            Error::InvalidValue("training attempt domain"),
        );
        let other_reveal = reveal.wire_for(other);
        let other_open_auth = authority(
            &key,
            &message(attempt.net, RevealSign, other, &other_reveal, "reveal-core"),
            None,
            Signer::Master,
        );
        let other_open_wire = [
            other_reveal.as_slice(),
            &other_open_auth.to_nbe(policy.caps).unwrap(),
        ]
        .concat();
        assert_eq!(
            RevealCore::decode_for(&mut Reader::new(&other_open_wire), version),
            Err(Error::UnsupportedVersion {
                expected: version.wire_version(),
                actual: other.wire_version()
            })
        );

        let mut current = parent.clone();
        commit.reserve_fee(&mut current, policy).unwrap();
        assert_eq!(current.spendable(payer).unwrap(), 0);
        let after_burn = current.root();
        assert_eq!(
            verify_reveal(
                &current,
                118,
                &commit,
                &other_reveal,
                &other_open_auth,
                policy
            ),
            Err(Error::InvalidValue("training attempt domain"))
        );
        verify_reveal(&current, 118, &commit, &open_core, &parsed_auth, policy).unwrap();
        assert_eq!(current.root(), after_burn);
        let mut stale = Ledger::new();
        install(&mut stale, author, 0, rule(&key));
        install(&mut stale, payer, 1100, rule(&key));
        assert!(verify_reveal(&stale, 118, &commit, &open_core, &parsed_auth, policy).is_err());
        assert_eq!(parent.root(), parent_root);
    }
}

#[test]
fn delegation_grant_version_is_an_eligibility_check() {
    let primary = HybridSecretKey::from_seeds(&[5; 32], &[6; 32]).unwrap();
    let delegate = HybridSecretKey::from_seeds(&[7; 32], &[8; 32]).unwrap();
    let initial = rule(&primary);
    let author = account(&initial);
    let ledger = Ledger::new();
    for version in [TrainingVersion::Prepared, TrainingVersion::Active] {
        let (attempt, context, policy) = setup(version, 1);
        let key = Key::new(delegate.public_key().unwrap(), policy.caps.key_bytes).unwrap();
        let terms = commitment(
            version,
            context,
            author,
            author,
            &[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            0,
        );
        let core = terms.wire_for(version);
        let sign = message(attempt.net, CommitSign, version, &core, "commit-core");
        let grant = |grant_version| {
            let input = [
                domain(grant_version, context).as_slice(),
                &author,
                &key.to_nbe(policy.caps.key_bytes).unwrap(),
            ]
            .concat();
            let m = message(
                attempt.net,
                TrainingDelegate,
                grant_version,
                &input,
                "training-delegation",
            );
            let expected = match grant_version {
                TrainingVersion::Prepared => {
                    "b512f1472df4d9044c5f6709506ebc1a855876d6125c9d82e28ec566f282f069"
                }
                TrainingVersion::Active => {
                    "297b1f35af0750768597d2339e1e1f353fbf3ba8b3cc1e12ca34680b15b97806"
                }
            };
            assert_eq!(
                h(HashContext::TrainingDelegation, &input),
                parse_hash(expected).unwrap()
            );
            Signer::TrainingDelegate {
                delegate: Box::new(key.clone()),
                grant: Box::new(
                    Sig::new(primary.sign(&m).unwrap(), policy.caps.sig_bytes).unwrap(),
                ),
            }
        };
        let accepted = grant(version);
        let auth = authority(&delegate, &sign, Some(initial.clone()), accepted.clone());
        let commit = verify_commitment(&ledger, attempt, &core, &auth, None, policy).unwrap();
        let other = if version == TrainingVersion::Prepared {
            TrainingVersion::Active
        } else {
            TrainingVersion::Prepared
        };
        let old_grant = grant(other);
        let wrong = authority(&delegate, &sign, Some(initial.clone()), old_grant.clone());
        let wrong_wire = wrong.to_nbe(policy.caps).unwrap();
        assert_eq!(
            AuthorityContent::from_nbe(&wrong_wire, policy.caps).unwrap(),
            wrong
        );
        assert_eq!(
            verify_commitment(&ledger, attempt, &core, &wrong, None, policy).unwrap_err(),
            Error::InvalidValue("authority witness slot"),
        );
        let open = opening(context, commit.id(), author).wire_for(version);
        let reveal = message(attempt.net, RevealSign, version, &open, "reveal-core");
        let wrong_open = authority(&delegate, &reveal, Some(initial.clone()), old_grant);
        assert_eq!(
            verify_reveal(&ledger, 18, &commit, &open, &wrong_open, policy),
            Err(Error::InvalidValue("reveal delegation mismatch"))
        );
        let right = authority(&delegate, &reveal, Some(initial.clone()), accepted);
        verify_reveal(&ledger, 18, &commit, &open, &right, policy).unwrap();
    }
}

#[derive(Clone, Debug, Default)]
struct Budget(Vec<Hash>);

impl RegistrationLedger for Budget {
    fn try_burn(
        &mut self,
        candidate: &RegistrationCandidate<'_>,
        _: u128,
    ) -> Result<bool, AdmissionError> {
        self.0.push(candidate.core.author);
        Ok(true)
    }
}

#[test]
fn active_admission_uses_selected_stamp_and_order_and_keeps_skips_private() {
    let version = TrainingVersion::Active;
    let (_, context, _) = setup(version, 101);
    let heights = TrialParameters::default().opening(context.start).unwrap();
    let start = RegistrationStart {
        context,
        heights,
        frozen: Default::default(),
    };
    let starts = BTreeMap::from([(context.start, start)]);
    let params = RegistrationParameters {
        stamp_bits: 8,
        ..Default::default()
    };
    let first = commitment(version, context, [1; 32], [1; 32], &[2, 0], 1100);
    let mut entries = Vec::new();
    for (author, leading) in [(1, 7), (2, 8), (3, 9)] {
        let mut candidate = CommitmentCore {
            author: [author; 32],
            payer: [author; 32],
            ..first
        };
        let wire = (0..4096)
            .find_map(|stamp| {
                candidate.stamp = stamp;
                let core = candidate.wire_for(version);
                let digest = h_fixture_unchecked("commit-stamp", &core);
                let bits: u32 = digest.iter().take_while(|x| **x == 0).count() as u32 * 8
                    + digest
                        .iter()
                        .find(|x| **x != 0)
                        .map_or(0, |x| x.leading_zeros());
                (bits == leading).then_some(core)
            })
            .unwrap();
        assert_eq!(stamp_passes(&wire, 8), leading >= 8);
        let id = h_fixture_unchecked("commit-core", &wire);
        // Framing and authentic authorities are exercised in the signed tests.
        entries.push((candidate, [wire, vec![0]].concat(), id));
    }
    let candidates: Vec<_> = entries
        .iter()
        .map(|(core, signed, _)| RegistrationCandidate {
            core: *core,
            signed,
            uses: 1,
            structural: false,
        })
        .collect();
    let live = LiveRegistrations::default();
    let run = |height, version, list: &[RegistrationCandidate<'_>], live: &LiveRegistrations| {
        enroll_block_for(
            params,
            EnrollmentContext {
                height,
                last_transition: 100,
                starts: &starts,
            },
            list,
            live,
            &Budget::default(),
            version,
            |_, _| Ok(true),
        )
    };
    assert_eq!(
        run(100, version, &candidates, &live).unwrap_err(),
        AdmissionError::Framing
    );
    assert_eq!(
        run(101, TrainingVersion::Prepared, &candidates, &live).unwrap_err(),
        AdmissionError::Framing
    );
    let result = run(101, version, &candidates, &live).unwrap();
    assert_eq!(result.burned, 2200);
    assert_eq!(result.ledger.0, [[2; 32], [3; 32]]);
    assert!(!result.live.occupies(&[1; 32]));
    let retry = run(102, version, &candidates, &result.live).unwrap();
    assert_eq!(
        (retry.registered.len(), retry.burned, retry.ledger.0.len()),
        (0, 0, 0)
    );
    assert_eq!(retry.live, result.live);

    let independent_order = |version: TrainingVersion, seed: Hash, core_id: Hash| {
        let wire = [
            version.wire_version().to_le_bytes().as_slice(),
            &4u32.to_le_bytes(),
            &2u32.to_le_bytes(),
            &context.anchor,
            &context.trial.to_le_bytes(),
            &seed,
            &core_id,
        ]
        .concat();
        let key = h_fixture_unchecked("registration-order", &wire);
        assert_eq!(registration_order_for(context, seed, core_id, version), key);
        key
    };
    let [a, b] = result.registered.as_slice() else {
        panic!("two enrollments")
    };
    assert_eq!((a.core_id, b.core_id), (entries[1].2, entries[2].2));
    let ranks = |version, seed| {
        independent_order(version, seed, a.core_id) < independent_order(version, seed, b.core_id)
    };
    let seed = (0..=u8::MAX)
        .map(|i| [i; 32])
        .find(|&seed| ranks(version, seed) != ranks(TrainingVersion::Prepared, seed))
        .unwrap();
    let ids = if ranks(version, seed) {
        [a.id, b.id]
    } else {
        [b.id, a.id]
    };
    let landing = LandingContext {
        height: heights.landing,
        start,
        seed,
        parent_model: [0; 32],
        last_structure: 0,
        slots: 2,
        limits: ResourceCharge::default(),
        through: None,
    };
    let select = |version| {
        admit_prefix_for(
            params,
            &landing,
            &result.live,
            &ids,
            version,
            |reg, _| Ok((reg.id, ResourceCharge::default())),
            |_, _| false,
        )
    };
    assert_eq!(select(version), Ok(ids.to_vec()));
    assert_eq!(
        select(TrainingVersion::Prepared),
        Err(AdmissionError::Order)
    );
}
