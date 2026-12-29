#[path = "pilot_search/scratch.rs"]
mod scratch;
use scratch::Scratch;

#[path = "../src/training.rs"]
mod training;

#[path = "../src/mining.rs"]
#[allow(dead_code, reason = "The grant fixture exercises the delay worker")]
mod mining;

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    sync::{Mutex, OnceLock},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, Encode, Error as CodecError, Hash, HashContext, Network, h};
use nacre_crypto::{HybridSecretKey, Key, Net, Sig, SigningMessage, SigningPurpose};
use nacre_edit::{Change, Declaration, Mode, Region, Span, Use};
use nacre_exam::{CatalogSource, Fixture, ObjectKey};
use nacre_ledger::{
    AcceptedAward, Account, AuthRule, AuthorityContent, AuthorityPolicy, BlockContext, BlockKind,
    HeightClose, Ledger, LedgerKey, LedgerLeaf, Proof, SettlementError, SettlementParameters,
    Signer, TrainingAttempt, TransactionRequest, TxParticipant, TxSender, VerifiedCommitment,
    verify_commitment, verify_reveal,
};
use nacre_model::Profile;
use nacre_order::{
    BlockHeader, OrderParameters, Rejection,
    node::{At, BlockInput, Coordinator, Failure, Select, TrainingResult},
};
use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
use nacre_rules::{
    GenesisBundle, ParameterTable, PoolCommitments,
    admission::{
        CommitmentCore, EnrollmentContext, LiveRegistrations, RegistrationCandidate,
        RegistrationParameters, RegistrationStart, stamp_passes,
    },
    capacity::Exponents,
    trials::{RevealCore, TrainingContext, TrialHeights, hiding_preimage},
};
use training::{Allowance, ByteLimit, Error, Request, Resource, Review};

const PRODUCER: Hash = [20; 32];
const TIME: u64 = 1_800_000_000_000;
const SALT: Hash = [21; 32];
const PAYLOAD: Hash = [22; 32];

// Grant and RandomX tests share the same process account. Keep the
// measured slot boundaries independent of the other fixture's workers.
static WORK_ACCOUNT_TEST: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy)]
struct Source;

impl CatalogSource for Source {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(objects().get(key.kind.name(), &key.id).map(|record| {
            assert!(record.wire().len() <= max);
            record.wire().to_vec()
        }))
    }
}

type Node = Coordinator<Source, Fixture>;

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn objects() -> &'static TraceFile {
    static OBJECTS: OnceLock<TraceFile> = OnceLock::new();
    OBJECTS.get_or_init(|| fixture_genesis_objects(root()).unwrap())
}

fn fixture_bundle(table: &ParameterTable) -> GenesisBundle {
    let object = |kind, summary| {
        let id = parse_hash(objects().summary(summary).unwrap().as_str().unwrap()).unwrap();
        objects().get(kind, &id).unwrap().wire()
    };
    let pool =
        PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards")).unwrap();
    GenesisBundle::build(
        Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
        TIME,
        Profile::NacreTiny,
        &live_documents(root()).unwrap(),
        table,
        pool,
    )
    .unwrap()
}

fn node(path: &Path, table: &ParameterTable, splits: Vec<Rejection>) -> Node {
    Coordinator::fixture(path, &fixture_bundle(table).genesis, table, Source, splits).unwrap()
}

fn head(node: &Node) -> At {
    node.read(Select::Head).unwrap().at()
}

fn stage(node: &mut Node, mut input: BlockInput, work_key: Hash) -> Hash {
    let mut header = BlockHeader::decode_exact(&input.header).unwrap();
    loop {
        match header.verify_work(&work_key) {
            Ok(()) => break,
            Err(CodecError::InvalidValue("block puzzle")) => header.nonce += 1,
            Err(error) => panic!("fixture work failed: {error}"),
        }
    }
    input.header = header.encode_to_vec();
    let id = node.stage(input).unwrap();
    node.follow([]).unwrap();
    assert_eq!(head(node).block_id, id);
    id
}

fn prepare(node: &Node, signed: &[u8]) -> (BlockInput, Hash, Vec<Hash>) {
    let pin = node.read(Select::Head).unwrap();
    let (input, snapshot, key, registrations) = node
        .prepare_registration_block_with_budget(
            pin.snapshot(),
            PRODUCER,
            TIME + 600_000 * (pin.at().height + 1),
            [signed],
            1,
            signed.len(),
        )
        .unwrap();
    assert_eq!(snapshot, pin.snapshot());
    (input, key, registrations)
}

fn append(node: &mut Node, producer: Hash) -> Hash {
    let id = node
        .stage_fixture_payment(head(node).block_id, producer)
        .unwrap();
    node.follow([]).unwrap();
    assert_eq!(head(node).block_id, id);
    id
}

struct Keys {
    primary: HybridSecretKey,
    delegate: HybridSecretKey,
    initial: AuthRule,
    author: Hash,
    holder: Key,
}

impl Keys {
    fn new() -> Self {
        let primary = HybridSecretKey::from_seeds(&[31; 32], &[32; 32]).unwrap();
        let delegate = HybridSecretKey::from_seeds(&[33; 32], &[34; 32]).unwrap();
        let initial = AuthRule::Single(Box::new(primary.public_key().unwrap()));
        let author = h(HashContext::Account, &initial.encode_to_vec());
        let holder = Key::new(delegate.public_key().unwrap(), usize::MAX).unwrap();
        Self {
            primary,
            delegate,
            initial,
            author,
            holder,
        }
    }

    fn request(&self, attempt: TrainingAttempt) -> Request {
        Request {
            anchor: attempt.anchor,
            start: attempt.start,
            trial: attempt.trial,
            author: self.author,
            delegate: self.holder.clone(),
        }
    }

    fn review(&self, node: &Node, attempt: TrainingAttempt) -> Result<Review, Error> {
        training::review(node, self.request(attempt), self.initial.clone(), None)
    }
}

fn proof(net: Net, use_for: SigningPurpose, core: &[u8], key: &HybridSecretKey) -> Proof {
    let message = SigningMessage::from_core(net, use_for, core).unwrap();
    Proof::new(vec![key.sign(&message).unwrap()]).unwrap()
}

fn context(attempt: TrainingAttempt) -> TrainingContext {
    TrainingContext {
        net: (attempt.net.network_id(), attempt.net.fork_id()),
        anchor: attempt.anchor,
        start: attempt.start,
        trial: attempt.trial,
    }
}

fn delegation_message(attempt: TrainingAttempt, author: Hash, key: &Key) -> SigningMessage {
    delegation_message_for(attempt, author, key, 6)
}

/// The grant message over the delegation tuple of one record version.
fn delegation_message_for(
    attempt: TrainingAttempt,
    author: Hash,
    key: &Key,
    version: u16,
) -> SigningMessage {
    // Independent wire assembly for comparison with the issued public result.
    let mut core = version.encode_to_vec();
    attempt.net.network_id().encode(&mut core);
    attempt.net.fork_id().encode(&mut core);
    core.extend(attempt.anchor);
    attempt.start.encode(&mut core);
    attempt.trial.encode(&mut core);
    core.extend(author);
    core.extend(key.to_nbe(usize::MAX).unwrap());
    SigningMessage::from_core_version(
        attempt.net,
        SigningPurpose::TrainingDelegate,
        version,
        &core,
    )
    .unwrap()
}

fn delegation(attempt: TrainingAttempt, author: Hash, key: &Key, primary: &HybridSecretKey) -> Sig {
    let witness = primary
        .sign(&delegation_message(attempt, author, key))
        .unwrap();
    Sig::new(witness, usize::MAX).unwrap()
}

fn authorize(
    attempt: TrainingAttempt,
    purpose: SigningPurpose,
    core: &[u8],
    signer: Signer,
    initial: &AuthRule,
    key: &HybridSecretKey,
) -> AuthorityContent {
    AuthorityContent {
        signer,
        initial: Some(initial.clone()),
        proof: proof(attempt.net, purpose, core, key),
    }
}

fn signed(core: &[u8], authority: &AuthorityContent, policy: AuthorityPolicy) -> Vec<u8> {
    let mut bytes = core.to_vec();
    bytes.extend(authority.to_nbe(policy.caps).unwrap());
    bytes.push(0); // absent sponsor
    bytes
}

fn exact_stamp(mut core: CommitmentCore<'_>, leading: u32) -> Vec<u8> {
    loop {
        let wire = core.wire();
        if stamp_passes(&wire, leading) && !stamp_passes(&wire, leading + 1) {
            return wire;
        }
        core.stamp = core.stamp.checked_add(1).unwrap();
    }
}

fn check_terms() {
    let table = ParameterTable::default();
    let money = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
    let params = RegistrationParameters::default();
    for start in [99, 100, 101] {
        for trial in [2, 3, 4] {
            let free = (start, trial) != (101, 2);
            assert_eq!(money.commitment.work_only(start, trial).unwrap(), free);
            let terms = |structural| {
                params
                    .terms(
                        TrainingContext {
                            net: (1, 0),
                            anchor: [5; 32],
                            start,
                            trial,
                        },
                        1,
                        structural,
                    )
                    .unwrap()
            };
            assert_eq!(terms(false), if free { (0, 24) } else { (1100, 20) });
            assert_eq!(terms(true), if free { (0, 28) } else { (101100, 24) });
        }
    }
    assert_eq!(0u128.checked_sub(1), None);
}

fn check_approval(
    node: &Node,
    keys: &Keys,
    attempt: TrainingAttempt,
    heights: TrialHeights,
    caps: AuthorityPolicy,
) -> String {
    let mut wrong = keys.request(attempt);
    wrong.anchor[0] ^= 1;
    assert!(matches!(
        training::review(node, wrong, keys.initial.clone(), None),
        Err(Error::Scope)
    ));
    // Exact anchor and j and the available next start.
    for start in [0, attempt.start - 1, attempt.start + 1] {
        let wrong = Request {
            start,
            ..keys.request(attempt)
        };
        assert!(matches!(
            training::review(node, wrong, keys.initial.clone(), None),
            Err(Error::Scope)
        ));
    }
    let wrong = Request {
        trial: attempt.trial + 1,
        ..keys.request(attempt)
    };
    assert!(matches!(
        training::review(node, wrong, keys.initial.clone(), None),
        Err(Error::Scope)
    ));
    let wrong = Request {
        author: [99; 32],
        ..keys.request(attempt)
    };
    assert!(matches!(
        training::review(node, wrong, keys.initial.clone(), None),
        Err(Error::Initial)
    ));
    let wrong = AuthRule::Single(Box::new(keys.holder.as_public_key().clone()));
    assert!(matches!(
        training::review(node, keys.request(attempt), wrong, None),
        Err(Error::Initial)
    ));
    let slh = nacre_crypto::HybridSlhSecretKey::from_seeds(&[41; 48], &[42; 32]);
    let initial = AuthRule::Single(Box::new(slh.public_key()));
    let request = Request {
        author: h(HashContext::Account, &initial.encode_to_vec()),
        ..keys.request(attempt)
    };
    assert!(matches!(
        training::review(node, request, initial, None),
        Err(Error::Initial)
    ));

    let signs = Cell::new(0);
    let stopped = Cell::new(false);
    let sign = |message: &SigningMessage| {
        signs.set(signs.get() + 1);
        assert_eq!(message.purpose(), SigningPurpose::TrainingDelegate);
        Ok(keys.primary.sign(message)?)
    };
    for cancel_at in [0, 1, 2, 3] {
        stopped.set(cancel_at == 0);
        let before = signs.get();
        let result = training::issue(
            node,
            keys.review(node, attempt).unwrap(),
            None,
            |review| {
                assert_eq!(
                    review.details(),
                    (attempt, heights, keys.author, &keys.holder)
                );
                match cancel_at {
                    1 => Err(Error::Cancelled),
                    2 => {
                        stopped.set(true);
                        Ok(())
                    }
                    _ => Ok(()),
                }
            },
            || stopped.get(),
            |message| {
                let result = sign(message);
                stopped.set(true);
                result
            },
            |_, _| panic!("cancelled grant reached holder"),
        );
        assert!(matches!(result, Err(Error::Cancelled)));
        assert_eq!(signs.get() - before, usize::from(cancel_at == 3));
    }

    let result = training::issue(
        node,
        keys.review(node, attempt).unwrap(),
        None,
        |_| Ok(()),
        || false,
        |message| Ok(keys.delegate.sign(message)?),
        |_, _| panic!("wrong primary reached holder"),
    );
    assert!(matches!(result, Err(Error::Invalid(_))));
    let mut public_wire = None;
    training::issue(
        node,
        keys.review(node, attempt).unwrap(),
        None,
        |review| {
            assert_eq!(
                review.details(),
                (attempt, heights, keys.author, &keys.holder)
            );
            Ok(())
        },
        || false,
        sign,
        |holder, wire| {
            assert_eq!(*holder, keys.holder);
            let bytes = URL_SAFE_NO_PAD.decode(&wire).unwrap();
            assert_eq!(URL_SAFE_NO_PAD.encode(&bytes), wire);
            let grant = Sig::from_nbe(&bytes, caps.caps.sig_bytes).unwrap();
            let message = delegation_message(attempt, keys.author, holder);
            keys.primary
                .public_key()
                .unwrap()
                .verify(&message, grant.as_witness())
                .unwrap();
            assert!(public_wire.replace(wire).is_none());
            Ok(())
        },
    )
    .unwrap();
    public_wire.unwrap()
}

fn check_issuer_capacity(node: &Node, keys: &Keys, attempt: TrainingAttempt, holder_path: &Path) {
    let before = node.read(Select::Head).unwrap();
    let ledger = before.ledger().ledger().root();
    let review = |allowance: &mut Allowance| {
        training::review(
            node,
            keys.request(attempt),
            keys.initial.clone(),
            Some(allowance),
        )
    };
    let check_unchanged = || {
        let after = node.read(Select::Head).unwrap();
        assert_eq!(after.snapshot(), before.snapshot());
        assert_eq!(after.ledger().ledger().root(), ledger);
        assert_eq!(after.ledger().ledger().account(keys.author).unwrap(), None);
    };
    let generous = Allowance {
        work: u64::MAX,
        scratch: u64::MAX,
    };
    let cases = |resource, offered| match resource {
        Resource::Work => Allowance {
            work: offered,
            ..generous
        },
        Resource::Scratch => Allowance {
            scratch: offered,
            ..generous
        },
    };
    let confirmed = Cell::new(0);
    let signed = Cell::new(0);
    let delivered = Cell::new(0);
    let issue = |allowance: &mut Allowance| {
        training::issue(
            node,
            keys.review(node, attempt).unwrap(),
            Some(allowance),
            |_| {
                confirmed.set(confirmed.get() + 1);
                Ok(())
            },
            || false,
            |message| {
                signed.set(signed.get() + 1);
                Ok(keys.primary.sign(message)?)
            },
            |holder, wire| {
                assert_eq!(*holder, keys.holder);
                delivered.set(delivered.get() + 1);
                fs::write(holder_path, wire).unwrap();
                Ok(())
            },
        )
    };

    for resource in [Resource::Work, Resource::Scratch] {
        let check_exhaustion = |error, offered, required| {
            assert!(matches!(
                error,
                Error::Capacity { resource: rejected, required: demand, available }
                    if rejected == resource && demand == required && available == offered
            ));
        };
        let mut zero = cases(resource, 0);
        let Err(Error::Capacity {
            resource: rejected,
            required: cost,
            available: 0,
        }) = review(&mut zero)
        else {
            panic!("zero review allowance must report demand");
        };
        assert_eq!(rejected, resource);
        assert_eq!(zero, cases(resource, 0));
        check_unchanged();
        for offered in [cost - 1, cost, cost + 1] {
            let mut allowance = cases(resource, offered);
            let result = review(&mut allowance);
            println!(
                "training review {resource:?}: demand {cost}, supply {offered}, expected admitted={}, observed admitted={}",
                offered >= cost,
                result.is_ok()
            );
            match result {
                Ok(approved) => {
                    assert!(offered >= cost);
                    assert_eq!(approved.details().0, attempt);
                    assert_eq!(approved.details().3, &keys.holder);
                    if resource == Resource::Work {
                        assert_eq!(allowance.work, offered - cost);
                    }
                }
                Err(error) => {
                    check_exhaustion(error, offered, cost);
                    assert!(offered < cost);
                    assert_eq!(allowance, cases(resource, offered));
                }
            }
            check_unchanged();
            assert!(!holder_path.exists());
        }

        let Err(Error::Capacity {
            resource: rejected,
            required: cost,
            available: 0,
        }) = issue(&mut zero)
        else {
            panic!("zero issue allowance must report demand");
        };
        assert_eq!(rejected, resource);
        assert_eq!(zero, cases(resource, 0));
        let successful_issues = if resource == Resource::Work { 0 } else { 2 };
        assert_eq!(
            (confirmed.get(), signed.get(), delivered.get()),
            (successful_issues, successful_issues, successful_issues)
        );
        assert!(!holder_path.exists());
        check_unchanged();
        for offered in [cost - 1, cost, cost + 1] {
            let mut allowance = cases(resource, offered);
            let effects = || (confirmed.get(), signed.get(), delivered.get());
            let prior = effects();
            let result = issue(&mut allowance);
            println!(
                "training issue {resource:?}: demand {cost}, supply {offered}, expected admitted={}, observed admitted={}",
                offered >= cost,
                result.is_ok()
            );
            match result {
                Ok(()) => {
                    assert!(offered >= cost);
                    assert_eq!(effects(), (prior.0 + 1, prior.1 + 1, prior.2 + 1));
                    assert_eq!(fs::metadata(holder_path).unwrap().len(), 4_502);
                    fs::remove_file(holder_path).unwrap();
                    if resource == Resource::Work {
                        assert_eq!(allowance.work, offered - cost);
                    }
                }
                Err(error) => {
                    check_exhaustion(error, offered, cost);
                    assert!(offered < cost);
                    assert_eq!(effects(), prior);
                    assert_eq!(allowance, cases(resource, offered));
                    assert!(!holder_path.exists());
                }
            }
            check_unchanged();
        }
    }
}

fn check_framing(
    attempt: TrainingAttempt,
    ledger: &Ledger,
    core: &[u8],
    auth: &AuthorityContent,
    policy: AuthorityPolicy,
) {
    let Signer::TrainingDelegate { delegate, grant } = &auth.signer else {
        panic!("tag 3 required")
    };
    let key = delegate.to_nbe(policy.caps.key_bytes).unwrap();
    let sig = grant.to_nbe(policy.caps.sig_bytes).unwrap();
    let key_len = delegate.as_public_key().to_nbe().len();
    let sig_len = grant.as_witness().encoded_len().unwrap();
    let content = auth.to_content(policy.caps).unwrap();
    let reveal_len = RevealCore::BYTES + auth.to_nbe(policy.caps).unwrap().len();
    assert_eq!(
        (key_len, sig_len, content.len(), reveal_len),
        (1_985, 3_374, 10_728, 10_960)
    );
    let initial = auth.initial.as_ref().unwrap();
    for (field, length) in [
        (ByteLimit::Key, key_len),
        (ByteLimit::Signature, sig_len),
        (ByteLimit::Authority, content.len()),
        (ByteLimit::Reveal, reveal_len),
    ] {
        for max in [length - 1, length, length + 1] {
            let mut synthetic = policy;
            match field {
                ByteLimit::Key => synthetic.caps.key_bytes = max,
                ByteLimit::Signature => synthetic.caps.sig_bytes = max,
                ByteLimit::Authority => synthetic.caps.authority_bytes = max,
                ByteLimit::Reveal => synthetic.reveal_bytes = max,
            }
            let result = training::checked_delegate_wire(initial, delegate, synthetic);
            if max < length {
                assert!(matches!(
                    result,
                    Err(Error::Bytes { field: rejected, length: actual, max: bound })
                        if rejected == field && actual == length && bound == max
                ));
            } else {
                assert_eq!(result.unwrap(), key);
            }
        }
    }
    for offset in [-1, 0, 1] {
        let fit = offset >= 0;
        assert_eq!(
            Key::from_nbe(&key, key_len.checked_add_signed(offset).unwrap()).is_ok(),
            fit
        );
        assert_eq!(
            Sig::from_nbe(&sig, sig_len.checked_add_signed(offset).unwrap()).is_ok(),
            fit
        );
        let caps = nacre_ledger::AuthorityCaps {
            key_bytes: key_len.checked_add_signed(offset).unwrap(),
            ..policy.caps
        };
        assert_eq!(auth.to_content(caps).is_ok(), fit);
        let caps = nacre_ledger::AuthorityCaps {
            sig_bytes: sig_len.checked_add_signed(offset).unwrap(),
            ..policy.caps
        };
        assert_eq!(auth.to_content(caps).is_ok(), fit);
    }
    assert!(Key::from_nbe(&key, usize::MAX).is_ok());
    assert!(Key::from_nbe(&key[..key.len() - 1], usize::MAX).is_err());
    assert!(Key::from_nbe(&[key.as_slice(), &[0]].concat(), usize::MAX).is_err());
    assert!(Sig::from_nbe(&sig, usize::MAX).is_ok());
    assert!(Sig::from_nbe(&sig[..sig.len() - 1], usize::MAX).is_err());
    assert!(Sig::from_nbe(&[sig.as_slice(), &[0]].concat(), usize::MAX).is_err());

    for max in [content.len() - 1, content.len(), content.len() + 1] {
        let caps = nacre_ledger::AuthorityCaps {
            authority_bytes: max,
            ..policy.caps
        };
        assert_eq!(
            AuthorityContent::from_content(&content, caps).is_ok(),
            max >= content.len()
        );
        assert_eq!(auth.to_content(caps).is_ok(), max >= content.len());
    }
    for tag in [2, 3, 4] {
        let mut bytes = content.clone();
        bytes[2] = tag;
        let parsed = AuthorityContent::from_content(&bytes, policy.caps);
        assert_eq!(parsed.as_ref().is_ok_and(|parsed| parsed == auth), tag == 3);
        if tag != 3 {
            assert!(parsed.is_err());
        }
    }
    for version in [5u16, 6, 7] {
        let mut bytes = core.to_vec();
        bytes[..2].copy_from_slice(&version.to_le_bytes());
        assert_eq!(
            verify_commitment(ledger, attempt, &bytes, auth, None, policy).is_ok(),
            version == 6
        );
    }
}

fn assert_invalid<T>(result: Result<T, CodecError>, reason: &'static str) {
    assert_eq!(result.err(), Some(CodecError::InvalidValue(reason)));
}

fn check_mutations(
    keys: &Keys,
    ledger: &Ledger,
    record: CommitmentCore<'_>,
    auth: &AuthorityContent,
    verified: &VerifiedCommitment,
    opening: RevealCore,
    reveal_auth: &AuthorityContent,
) {
    let attempt = verified.attempt();
    let policy = verified.policy();
    let a = attempt.start;
    let b = a + 17;
    let wire = record.wire();
    let opening_wire = opening.wire();
    let commit = |core: &[u8], authority: &AuthorityContent| {
        verify_commitment(ledger, attempt, core, authority, None, policy)
    };
    let reveal = |core: &[u8], authority: &AuthorityContent| {
        verify_reveal(ledger, b, verified, core, authority, policy)
    };
    let sign_as_delegate = |purpose, core: &[u8]| {
        authorize(
            attempt,
            purpose,
            core,
            auth.signer.clone(),
            &keys.initial,
            &keys.delegate,
        )
    };
    let sign_as_master = |purpose, core: &[u8]| {
        authorize(
            attempt,
            purpose,
            core,
            Signer::Master,
            &keys.initial,
            &keys.primary,
        )
    };
    let Signer::TrainingDelegate { delegate, grant } = &auth.signer else {
        panic!("tag 3 required");
    };
    let other = HybridSecretKey::from_seeds(&[35; 32], &[36; 32]).unwrap();
    let other_key = Key::new(other.public_key().unwrap(), policy.caps.key_bytes).unwrap();
    let other_rule = AuthRule::Single(Box::new(other.public_key().unwrap()));
    let other_author = h(HashContext::Account, &other_rule.encode_to_vec());

    for changed in [
        TrainingAttempt {
            net: Net::new(attempt.net.network_id() ^ 1, attempt.net.fork_id()).unwrap(),
            ..attempt
        },
        TrainingAttempt {
            net: Net::new(attempt.net.network_id(), attempt.net.fork_id() ^ 1).unwrap(),
            ..attempt
        },
        TrainingAttempt {
            anchor: [99; 32],
            ..attempt
        },
        TrainingAttempt {
            start: a + 1,
            ..attempt
        },
        TrainingAttempt {
            trial: attempt.trial + 1,
            ..attempt
        },
    ] {
        let bad = CommitmentCore {
            context: context(changed),
            ..record
        }
        .wire();
        let authority = authorize(
            changed,
            SigningPurpose::CommitSign,
            &bad,
            auth.signer.clone(),
            &keys.initial,
            &keys.delegate,
        );
        assert_invalid(
            verify_commitment(ledger, changed, &bad, &authority, None, policy),
            "authority witness slot",
        );
        let bad = RevealCore {
            context: context(changed),
            ..opening
        }
        .wire();
        let authority = authorize(
            changed,
            SigningPurpose::RevealSign,
            &bad,
            auth.signer.clone(),
            &keys.initial,
            &keys.delegate,
        );
        assert_invalid(reveal(&bad, &authority), "training attempt domain");
    }

    let bad = CommitmentCore {
        author: other_author,
        payer: other_author,
        ..record
    }
    .wire();
    let wrong_author = authorize(
        attempt,
        SigningPurpose::CommitSign,
        &bad,
        auth.signer.clone(),
        &other_rule,
        &keys.delegate,
    );
    assert_invalid(commit(&bad, &wrong_author), "authority witness slot");
    let bad = RevealCore {
        author: other_author,
        ..opening
    }
    .wire();
    let wrong_author = sign_as_delegate(SigningPurpose::RevealSign, &bad);
    assert_invalid(reveal(&bad, &wrong_author), "reveal commitment or parent");

    let wrong_delegate = Signer::TrainingDelegate {
        delegate: Box::new(other_key.clone()),
        grant: grant.clone(),
    };
    let bad = authorize(
        attempt,
        SigningPurpose::CommitSign,
        &wire,
        wrong_delegate,
        &keys.initial,
        &other,
    );
    assert_invalid(commit(&wire, &bad), "authority witness slot");

    let other_grant = delegation(attempt, keys.author, &other_key, &keys.primary);
    let alternate = authorize(
        attempt,
        SigningPurpose::RevealSign,
        &opening_wire,
        Signer::TrainingDelegate {
            delegate: Box::new(other_key),
            grant: Box::new(other_grant),
        },
        &keys.initial,
        &other,
    );
    assert_invalid(
        reveal(&opening_wire, &alternate),
        "reveal delegation mismatch",
    );

    let master_commit = sign_as_master(SigningPurpose::CommitSign, &wire);
    let master_reveal = sign_as_master(SigningPurpose::RevealSign, &opening_wire);
    assert_invalid(
        reveal(&opening_wire, &master_reveal),
        "reveal delegation mismatch",
    );
    let direct = commit(&wire, &master_commit).unwrap();
    let direct_opening = RevealCore {
        commit: direct.id(),
        ..opening
    }
    .wire();
    let direct_reveal =
        |auth: &AuthorityContent| verify_reveal(ledger, b, &direct, &direct_opening, auth, policy);
    direct_reveal(&sign_as_master(SigningPurpose::RevealSign, &direct_opening)).unwrap();
    assert_invalid(
        direct_reveal(&sign_as_delegate(
            SigningPurpose::RevealSign,
            &direct_opening,
        )),
        "reveal delegation mismatch",
    );

    let mut missing = reveal_auth.clone();
    missing.initial = None;
    assert_invalid(
        reveal(&opening_wire, &missing),
        "reveal delegation mismatch",
    );
    let mut missing = auth.clone();
    missing.initial = None;
    assert_invalid(commit(&wire, &missing), "initial account authority");

    let first = &auth.proof.as_slice()[0];
    let second = &reveal_auth.proof.as_slice()[0];
    assert!(first != second, "each direct record needs its own witness");
    let mut author = auth.clone();
    let mut opening_author = reveal_auth.clone();
    for count in [0, 1, 2] {
        author.proof = Proof::new(vec![first.clone(); count]).unwrap();
        opening_author.proof = Proof::new(vec![second.clone(); count]).unwrap();
        assert_eq!(commit(&wire, &author).is_ok(), count == 1);
        assert_eq!(reveal(&opening_wire, &opening_author).is_ok(), count == 1);
    }
    opening_author.proof = auth.proof.clone();
    assert_invalid(
        reveal(&opening_wire, &opening_author),
        "authority witness slot",
    );
    for version in [5u16, 6, 7] {
        let mut bytes = opening_wire.clone();
        bytes[..2].copy_from_slice(&version.to_le_bytes());
        assert_eq!(reveal(&bytes, reveal_auth).is_ok(), version == 6);
    }
    let mut wrong_sig = reveal_auth.clone();
    let other_trial = TrainingAttempt {
        trial: attempt.trial + 1,
        ..attempt
    };
    wrong_sig.signer = Signer::TrainingDelegate {
        delegate: delegate.clone(),
        grant: Box::new(delegation(
            other_trial,
            keys.author,
            delegate,
            &keys.primary,
        )),
    };
    assert_invalid(
        reveal(&opening_wire, &wrong_sig),
        "reveal delegation mismatch",
    );

    let mut changed = ledger.clone();
    let installed = Account {
        balance: 1_000_000,
        auth: Some(keys.initial.clone()),
        ..Account::default()
    };
    changed
        .insert(
            LedgerKey::Account(keys.author),
            LedgerLeaf::Account(Box::new(installed)),
        )
        .unwrap();
    assert_invalid(
        verify_commitment(&changed, attempt, &wire, auth, None, policy),
        "initial account authority",
    );
    assert_invalid(
        verify_reveal(&changed, b, verified, &opening_wire, reveal_auth, policy),
        "initial account authority",
    );

    let mut funded = ledger.clone();
    funded
        .insert(
            LedgerKey::Account(keys.author),
            LedgerLeaf::Account(Box::new(Account::with_balance(1_000_000))),
        )
        .unwrap();
    for fee in [0, 1, 1100] {
        let raw = CommitmentCore { fee, ..record }.wire();
        let authority = sign_as_delegate(SigningPurpose::CommitSign, &raw);
        let result = verify_commitment(&funded, attempt, &raw, &authority, None, policy);
        if fee == 0 {
            result.unwrap();
        } else {
            assert_invalid(result, "training delegation role");
        }
    }
    let sponsored = CommitmentCore {
        payer: other_author,
        ..record
    }
    .wire();
    let sponsor = authorize(
        attempt,
        SigningPurpose::CommitPay,
        &sponsored,
        Signer::Master,
        &other_rule,
        &other,
    );
    let author = sign_as_delegate(SigningPurpose::CommitSign, &sponsored);
    assert_invalid(
        verify_commitment(ledger, attempt, &sponsored, &author, Some(&sponsor), policy),
        "training delegation role",
    );
    assert_invalid(commit(&sponsored, &author), "commitment fee authorization");
    check_transaction(&funded, keys, verified, auth);
}

fn check_transaction(
    ledger: &Ledger,
    keys: &Keys,
    commit: &VerifiedCommitment,
    auth: &AuthorityContent,
) {
    let attempt = commit.attempt();
    let policy = commit.policy();
    let mut tx = 1u16.encode_to_vec();
    attempt.net.network_id().encode(&mut tx);
    attempt.net.fork_id().encode(&mut tx);
    TxSender {
        participant: TxParticipant {
            account: keys.author,
            lane: 0,
            nonce: 0,
            initial: Some(keys.initial.clone()),
        },
        signer: auth.signer.clone(),
    }
    .encode_with_caps(policy.caps, &mut tx)
    .unwrap();
    1u128.encode(&mut tx); // max base fee
    0u128.encode(&mut tx); // tip
    200_000u64.encode(&mut tx);
    attempt.start.encode(&mut tx);
    tx.extend([0, 1, 0]); // absent sponsor, one action, Transfer
    tx.extend(PRODUCER);
    tx.extend([0; 32]); // base asset
    1u128.encode(&mut tx);
    tx.push(0); // empty memo
    let proof = proof(attempt.net, SigningPurpose::Tx, &tx, &keys.delegate);
    let request = TransactionRequest {
        net: attempt.net,
        core: &tx,
        sender_proof: &proof,
        payer_proof: None,
        base_rate: 1,
    };
    assert!(matches!(
        request.prepare_inclusion(ledger, attempt.start, policy),
        Err(CodecError::InvalidValue("training delegate transaction"))
    ));
}

fn declaration(node: &Node, structural: bool) -> Vec<u8> {
    let pin = node.read(Select::Head).unwrap();
    let model = node.model().unwrap();
    let (id, tensor) = model
        .manifest()
        .tensors()
        .iter()
        .enumerate()
        .find(|(_, tensor)| tensor.name() == "embed_tokens.weight")
        .unwrap();
    Declaration {
        rebase: false,
        layout_version: pin.release().point.height,
        changes: if structural {
            vec![Change::AddLayer]
        } else {
            vec![]
        },
        uses: vec![Use {
            mode: Mode::Write,
            expected: pin.at().height,
            region: Region {
                tensor_id: id as u64,
                slot: None,
                axes: vec![Span { lo: 0, hi: 1 }; tensor.shape().len()],
            },
        }],
    }
    .encode(&pin.edit_limits())
    .unwrap()
}

fn check_stamps(
    node: &Node,
    keys: &Keys,
    attempt: TrainingAttempt,
    signer: &Signer,
    policy: AuthorityPolicy,
    core: CommitmentCore<'_>,
) -> (BlockInput, Hash, Hash, Vec<u8>, AuthorityContent) {
    let pin = node.read(Select::Head).unwrap();
    let table = pin.parameters();
    let stamp = table.value(6, "StampBits").unwrap() as u32;
    let structure = table.value(6, "StructureBits").unwrap() as u32;
    let free = table.value(6, "FreeBits").unwrap() as u32;
    let mut admitted = None;
    for structural in [false, true] {
        let declaration = declaration(node, structural);
        let bits = stamp + free + if structural { structure } else { 0 };
        for leading in [bits - 1, bits, bits + 1] {
            let raw = exact_stamp(
                CommitmentCore {
                    declaration: &declaration,
                    ..core
                },
                leading,
            );
            let auth = authorize(
                attempt,
                SigningPurpose::CommitSign,
                &raw,
                signer.clone(),
                &keys.initial,
                &keys.delegate,
            );
            let wire = signed(&raw, &auth, policy);
            let id = h(HashContext::Commit, &wire);
            let (block, key, registrations) = prepare(node, &wire);
            if leading < bits {
                assert!(
                    registrations.is_empty(),
                    "structural={structural} leading={leading}"
                );
            } else {
                assert_eq!(
                    registrations,
                    vec![id],
                    "structural={structural} leading={leading}"
                );
                if !structural && leading == bits {
                    assert_eq!(wire.len(), 11_023);
                    for count in [1, 2] {
                        let bytes = count * wire.len();
                        // Charge both occurrences of a repeated record and
                        // select its ID once.
                        for offset in [-1, 0, 1] {
                            let entries_cap = count.checked_add_signed(offset).unwrap();
                            let bytes_cap = bytes.checked_add_signed(offset).unwrap();
                            for (max_entries, max_bytes, exhausted) in [
                                (entries_cap, bytes + 1, "registration queue entries"),
                                (count + 1, bytes_cap, "registration queue bytes"),
                            ] {
                                let outcome = node.prepare_registration_block_with_budget(
                                    pin.snapshot(),
                                    PRODUCER,
                                    TIME + 600_000 * (pin.at().height + 1),
                                    std::iter::repeat_n(wire.as_slice(), count),
                                    max_entries,
                                    max_bytes,
                                );
                                if offset < 0 {
                                    assert!(
                                        matches!(outcome, Err(Failure::StagingCapacity(field)) if field == exhausted)
                                    );
                                } else {
                                    let (other, snapshot, other_key, ids) = outcome.unwrap();
                                    assert_eq!(other.header, block.header);
                                    assert_eq!(other.body, block.body);
                                    assert_eq!(snapshot, pin.snapshot());
                                    assert_eq!(other_key, key);
                                    assert_eq!(ids, registrations);
                                }
                            }
                        }
                    }
                    admitted = Some((block, key, id, raw, auth));
                }
            }
        }
    }
    admitted.unwrap()
}

fn check_turn_cancellation(
    node: &Node,
    core: CommitmentCore<'_>,
    authority: &AuthorityContent,
    verified: &VerifiedCommitment,
    heights: TrialHeights,
) {
    let pin = node.read(Select::Head).unwrap();
    let attempt = verified.attempt();
    let terms =
        SettlementParameters::from_checked_table(&pin.parameters().encode_to_vec()).unwrap();
    let block = BlockContext {
        net: attempt.net,
        genesis: pin.genesis().hash(),
        parent: pin.at().block_id,
        pool: core.pool,
        kind: BlockKind::Ordinary(attempt),
    };
    let mut journal = pin.ledger().begin_height(&terms, block).unwrap();
    assert_eq!(journal.effective_parent().root(), verified.start_root());
    let starts = BTreeMap::from([(
        heights.start,
        RegistrationStart {
            context: core.context,
            heights,
            frozen: Exponents::default(),
        },
    )]);
    let bytes = signed(&core.wire(), authority, verified.policy());
    let (mut live, enrolled) = journal
        .enroll_training(
            RegistrationParameters {
                stamp_bits: pin.parameters().value(6, "StampBits").unwrap() as u32,
                free_bits: pin.parameters().value(6, "FreeBits").unwrap() as u32,
                ..RegistrationParameters::default()
            },
            EnrollmentContext {
                height: heights.start,
                last_transition: 0,
                starts: &starts,
            },
            &[RegistrationCandidate {
                signed: &bytes,
                core,
                uses: 1,
                structural: false,
            }],
            &LiveRegistrations::default(),
            |_, _| Ok(Some(verified.clone())),
        )
        .unwrap();
    assert!(enrolled.contains_key(&verified.id()));
    assert_eq!(journal.ledger().root(), verified.start_root());
    let height = heights.start + 1;
    let accepted = BTreeSet::new();
    assert!(live.finish_height(height, false, &accepted).is_empty());
    assert!(live.get(&verified.id()).is_some());
    assert_eq!(live.finish_height(height, true, &accepted), [verified.id()]);
    assert!(live.get(&verified.id()).is_none());
    assert!(live.finish_height(height, true, &accepted).is_empty());
    assert_eq!(journal.ledger().root(), verified.start_root());
}

fn check_landing(
    node: &Node,
    commit: &VerifiedCommitment,
    opening: &[u8],
    authority: &AuthorityContent,
    b: u64,
) {
    let attempt = commit.attempt();
    for height in [b - 1, b, b + 1] {
        let pin = node.read(Select::Height(height - 1)).unwrap();
        let terms =
            SettlementParameters::from_checked_table(&pin.parameters().encode_to_vec()).unwrap();
        let block = BlockContext {
            net: attempt.net,
            genesis: pin.genesis().hash(),
            parent: pin.at().block_id,
            pool: pin.header().unwrap().pool,
            kind: BlockKind::Improvement {
                attempt,
                start_root: commit.start_root(),
            },
        };
        let journal = pin.ledger().begin_staggered_height(&terms, block, None);
        if height != b {
            assert!(matches!(
                journal,
                Err(SettlementError::Ledger(CodecError::InvalidValue(
                    "trial context"
                )))
            ));
            continue;
        }
        let mut journal = journal.unwrap();
        journal
            .verify_enrolled_opening(commit, opening, authority)
            .unwrap();
        let mut award = AcceptedAward {
            commit: commit.id(),
            author: commit.author(),
            gain: 1,
            bounty: None,
        };
        let preview = |award| {
            journal.preview_state(HeightClose {
                accepted: &[award],
                gain: 1,
                model: pin.release().point.model,
                minimum: pin.ledger().state().minimum,
                upgrade: pin.ledger().state().upgrade,
                producer: PRODUCER,
            })
        };
        preview(award).unwrap();
        award.author = [93; 32];
        assert!(matches!(
            preview(award),
            Err(SettlementError::Ledger(CodecError::InvalidValue(
                "awards differ from verified openings"
            )))
        ));
    }
}

fn rejection(parent: At) -> Rejection {
    let activation = parent.height + 1;
    let proposal = [91; 32];
    let mut raw = vec![1, 0];
    parent.network.encode(&mut raw);
    parent.fork.encode(&mut raw);
    activation.encode(&mut raw);
    proposal.encode(&mut raw);
    0u32.encode(&mut raw);
    Rejection {
        activation,
        parent: parent.block_id,
        proposal,
        artifact: None,
        digest: h(HashContext::ForkId, &raw),
    }
}

fn check_branch(
    table: &ParameterTable,
    path: &Path,
    main: &Node,
    keys: &Keys,
    attempt: TrainingAttempt,
    approved_at_anchor: Review,
) {
    let payment = main
        .read(Select::Height(attempt.start - 1))
        .unwrap()
        .inputs()
        .unwrap()
        .clone();
    let parent = main.read(Select::Height(attempt.start)).unwrap();
    let mut split = node(&path.join("split"), table, vec![rejection(parent.at())]);
    split.stage(payment).unwrap();
    let id = split.stage(parent.inputs().unwrap().clone()).unwrap();
    split.follow([]).unwrap();
    assert_eq!(head(&split).block_id, id);
    assert!(matches!(
        keys.review(&split, attempt),
        Err(Error::Checked(Failure::NotFound))
    ));
    drop(split);
    let split = node(&path.join("split"), table, vec![rejection(parent.at())]);
    assert!(matches!(
        keys.review(&split, attempt),
        Err(Error::Checked(Failure::NotFound))
    ));
    drop(split);

    let mut sibling = node(&path.join("sibling"), table, vec![]);
    let replacement = append(&mut sibling, [92; 32]);
    assert_ne!(replacement, attempt.anchor);
    assert!(matches!(keys.review(&sibling, attempt), Err(Error::Scope)));
    assert!(matches!(
        training::issue(
            &sibling,
            approved_at_anchor,
            None,
            |_| panic!("stale branch reached confirmation"),
            || false,
            |_| panic!("stale branch reached signer"),
            |_, _| panic!("stale branch reached delivery"),
        ),
        Err(Error::Changed)
    ));
}

#[test]
fn pilot_authority_delegate_pair() {
    let _account = WORK_ACCOUNT_TEST
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    check_terms();
    let scratch = Scratch::new();
    let path = scratch.0.join("main");
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1), (7, "Maturity", 25)])
        .unwrap();
    let mut main = node(&path, &table, vec![]);
    let keys = Keys::new();
    let anchor = append(&mut main, PRODUCER);
    let pin = main.read(Select::Head).unwrap();
    let wire = pin.training_wire(2).unwrap();
    let attempt = wire.attempt;
    assert_eq!(
        (attempt.anchor, attempt.start, attempt.trial),
        (anchor, 2, 0)
    );
    let heights = nacre_rules::trials::TrialParameters::default()
        .opening_with_maturity(2, 25)
        .unwrap();
    for height in [1, 2, 3, 4] {
        assert_eq!(heights.registers(height), (2..=3).contains(&height));
    }
    let policy = wire.authority;
    check_issuer_capacity(&main, &keys, attempt, &scratch.0.join("capacity.sig"));
    let approved_at_anchor = keys.review(&main, attempt).unwrap();
    let old_review = keys.review(&main, attempt).unwrap();
    let wire = check_approval(&main, &keys, attempt, heights, policy);
    let grant_path = scratch.0.join("holder.sig");
    fs::write(&grant_path, wire).unwrap();
    drop(main);

    // Reopen the checked branch and load only the approved holder's public grant.
    let mut main = node(&path, &table, vec![]);
    let bytes = URL_SAFE_NO_PAD
        .decode(fs::read(&grant_path).unwrap())
        .unwrap();
    let grant = Sig::from_nbe(&bytes, policy.caps.sig_bytes).unwrap();
    let signer = Signer::TrainingDelegate {
        delegate: Box::new(keys.holder.clone()),
        grant: Box::new(grant),
    };
    let pin = main.read(Select::Head).unwrap();
    let header = pin.header().unwrap();
    let declaration = declaration(&main, false);
    let mut core = CommitmentCore {
        context: context(attempt),
        rules: header.rules,
        pool: header.pool,
        author: keys.author,
        payer: keys.author,
        hidden: h(
            HashContext::CommitHide,
            &hiding_preimage(context(attempt), keys.author, SALT, PAYLOAD),
        ),
        bounty: None,
        expected: None,
        declaration: &declaration,
        fee: 0,
        stamp: 0,
    };
    let (block, work_key, id, raw, auth) =
        check_stamps(&main, &keys, attempt, &signer, policy, core);
    core.stamp = u64::from_le_bytes(raw[raw.len() - 8..].try_into().unwrap());
    assert_eq!(core.wire(), raw);
    let ledger = pin.ledger().ledger();
    let verified = verify_commitment(ledger, attempt, &raw, &auth, None, policy).unwrap();
    assert_eq!(
        (
            verified.id(),
            verified.author(),
            verified.payer(),
            verified.fee()
        ),
        (id, keys.author, keys.author, 0)
    );
    let mut reserved = ledger.clone();
    verified.reserve_fee(&mut reserved, policy).unwrap();
    assert_eq!(reserved.root(), ledger.root());
    // This version 6 network refuses a grant over a later record version's
    // tuple, in the ledger and in the node's registration template.
    for version in [7, 8] {
        let message = delegation_message_for(attempt, keys.author, &keys.holder, version);
        let later = Signer::TrainingDelegate {
            delegate: Box::new(keys.holder.clone()),
            grant: Box::new(Sig::new(keys.primary.sign(&message).unwrap(), usize::MAX).unwrap()),
        };
        let later = authorize(
            attempt,
            SigningPurpose::CommitSign,
            &raw,
            later,
            &keys.initial,
            &keys.delegate,
        );
        assert!(verify_commitment(ledger, attempt, &raw, &later, None, policy).is_err());
        assert!(prepare(&main, &signed(&raw, &later, policy)).2.is_empty());
    }
    let opening = RevealCore {
        context: context(attempt),
        commit: id,
        author: keys.author,
        draw: [23; 32],
        salt: SALT,
        payload: PAYLOAD,
        length: 1,
        signals: 0,
    };
    let reveal = opening.wire();
    let reveal_auth = authorize(
        attempt,
        SigningPurpose::RevealSign,
        &reveal,
        signer.clone(),
        &keys.initial,
        &keys.delegate,
    );
    assert_eq!(
        auth.initial.as_ref().unwrap().encode_to_vec(),
        reveal_auth.initial.as_ref().unwrap().encode_to_vec()
    );
    let mut signer_bytes = Vec::new();
    auth.signer
        .encode_with_caps(policy.caps, &mut signer_bytes)
        .unwrap();
    let mut opening_signer = Vec::new();
    reveal_auth
        .signer
        .encode_with_caps(policy.caps, &mut opening_signer)
        .unwrap();
    assert_eq!(signer_bytes, opening_signer);
    let mut reveal_wire = reveal.clone();
    reveal_wire.extend(reveal_auth.to_nbe(policy.caps).unwrap());
    let (reveal_core, authority_wire) = reveal_wire.split_at(RevealCore::BYTES);
    let reveal_auth = AuthorityContent::from_nbe(authority_wire, policy.caps).unwrap();
    verify_reveal(
        ledger,
        heights.landing,
        &verified,
        reveal_core,
        &reveal_auth,
        policy,
    )
    .unwrap();
    check_framing(attempt, ledger, &raw, &auth, policy);
    check_mutations(&keys, ledger, core, &auth, &verified, opening, &reveal_auth);
    check_turn_cancellation(&main, core, &auth, &verified, heights);

    stage(&mut main, block, work_key);
    assert!(matches!(
        training::issue(
            &main,
            old_review,
            None,
            |_| panic!("stale approval after append"),
            || false,
            |_| panic!("stale approval reached signer"),
            |_, _| panic!("stale approval reached holder")
        ),
        Err(Error::Changed)
    ));
    assert!(
        keys.review(&main, attempt).is_ok(),
        "last registration height"
    );
    let status = main.parent_status(id, None).unwrap();
    assert!(status.occupied());
    assert_eq!(
        (status.registration.fee, status.registration.height),
        (0, heights.start)
    );
    let pin = main.read(Select::Head).unwrap();
    assert_eq!(pin.ledger().ledger().account(keys.author).unwrap(), None);
    assert_eq!(pin.ledger().ledger().spendable(keys.author).unwrap(), 0);

    // Another valid proof and stamp for this author consumes no second turn.
    let retry = exact_stamp(
        CommitmentCore {
            hidden: [96; 32],
            ..core
        },
        9,
    );
    let retry_auth = authorize(
        attempt,
        SigningPurpose::CommitSign,
        &retry,
        signer,
        &keys.initial,
        &keys.delegate,
    );
    let retry = signed(&retry, &retry_auth, policy);
    assert_ne!(h(HashContext::Commit, &retry), id);
    assert!(prepare(&main, &retry).2.is_empty());
    drop(main);

    let mut main = node(&path, &table, vec![]);
    assert!(main.parent_status(id, None).unwrap().occupied());
    assert!(prepare(&main, &retry).2.is_empty());
    check_branch(
        &table,
        &scratch.0,
        &main,
        &keys,
        attempt,
        approved_at_anchor,
    );
    append(&mut main, PRODUCER);
    assert!(
        matches!(keys.review(&main, attempt), Err(Error::Closed)),
        "after registration close"
    );
    while head(&main).height < heights.landing {
        append(&mut main, PRODUCER);
    }
    check_landing(&main, &verified, &reveal, &reveal_auth, heights.landing);
    assert_eq!(
        main.parent_status(id, None).unwrap().attempt,
        TrainingResult::Forfeited
    );
    assert_eq!(
        main.read(Select::Head)
            .unwrap()
            .ledger()
            .ledger()
            .spendable(keys.author)
            .unwrap(),
        0
    );
    while head(&main).height < 25 {
        append(&mut main, PRODUCER);
    }
    let paid = main
        .read(Select::Head)
        .unwrap()
        .training_wire(26)
        .unwrap()
        .attempt;
    assert_eq!((paid.start, paid.trial), (26, 1));
    assert!(matches!(keys.review(&main, paid), Err(Error::Paid)));
}

/// The fixture catalog with its stored Pool replaced by the founding Pool 4.
#[derive(Clone)]
struct FoundingSource {
    pool: Hash,
    wire: Vec<u8>,
}

impl CatalogSource for FoundingSource {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        if key == ObjectKey::new(nacre_exam::ObjectKind::Pool, self.pool) {
            assert!(self.wire.len() <= max);
            return Ok(Some(self.wire.clone()));
        }
        Source.fetch(key, max)
    }
}

/// A disposable founding network from the repository's spec 16 sources and
/// the fixture catalog's loss buckets and Suites.
fn founding_node(path: &Path, table: &ParameterTable) -> Coordinator<FoundingSource, Fixture> {
    let object = |kind, summary| {
        let id = parse_hash(objects().summary(summary).unwrap().as_str().unwrap()).unwrap();
        objects().get(kind, &id).unwrap().wire()
    };
    let pool = nacre_exam::Pool::decode_exact(object("Pool", "pool")).unwrap();
    let wire = nacre_exam::SafetyPool {
        loss: pool.loss,
        suites: pool.suites,
    }
    .encode_to_vec();
    let spec = root().join("spec");
    let document = fs::read(spec.join("16-safety.md")).unwrap();
    let definitions = nacre_rules::DEFINITION_PATHS.map(|name| fs::read(spec.join(name)).unwrap());
    let bundle = nacre_rules::founding(
        &document,
        definitions.each_ref().map(Vec::as_slice),
        table,
        nacre_rules::FoundingProfile {
            network: Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
            time_ms: TIME,
            model: Profile::NacreTiny,
            pool: &wire,
            suites: object("Suites", "guards"),
        },
    )
    .unwrap();
    let source = FoundingSource {
        pool: bundle.genesis.pool,
        wire,
    };
    Coordinator::fixture(path, &bundle.genesis, table, source, vec![]).unwrap()
}

/// On a founding network the reviewed grant signs the version 8 tuple
/// `training-delegate (8:u16,Net,anchor,start,trial,author,delegate:Key)`
/// selected by the checked rules, and verifies under no earlier version.
#[test]
fn founding_grant_signs_the_version_8_tuple() {
    let _account = WORK_ACCOUNT_TEST
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let scratch = Scratch::new();
    let table = ParameterTable::founding_tiny(nacre_rules::SafetyMoney::default()).unwrap();
    let node = founding_node(&scratch.0.join("founding"), &table);
    let keys = Keys::new();
    let pin = node.read(Select::Head).unwrap();
    let wire = pin.training_wire(pin.at().height + 1).unwrap();
    let policy = wire.authority;
    assert!(policy.safety);
    assert_eq!(policy.training_wire_version(), 8);
    let attempt = wire.attempt;
    let review =
        training::review(&node, keys.request(attempt), keys.initial.clone(), None).unwrap();
    let signed = Cell::new(None);
    let delivered = Cell::new(None);
    training::issue(
        &node,
        review,
        None,
        |_| Ok(()),
        || false,
        |message| {
            signed.set(Some(message.clone()));
            Ok(keys.primary.sign(message)?)
        },
        |holder, wire| {
            assert_eq!(holder, &keys.holder);
            delivered.set(Some(wire));
            Ok(())
        },
    )
    .unwrap();
    let founding = delegation_message_for(attempt, keys.author, &keys.holder, 8);
    assert_eq!(signed.take().unwrap(), founding);
    let grant = URL_SAFE_NO_PAD.decode(delivered.take().unwrap()).unwrap();
    let grant = Sig::from_nbe(&grant, policy.caps.sig_bytes).unwrap();
    let primary = keys.primary.public_key().unwrap();
    primary.verify(&founding, grant.as_witness()).unwrap();
    for version in [6, 7] {
        let earlier = delegation_message_for(attempt, keys.author, &keys.holder, version);
        assert!(primary.verify(&earlier, grant.as_witness()).is_err());
    }
}

fn ample_allowance() -> Allowance {
    Allowance {
        work: u64::MAX,
        scratch: u64::MAX,
    }
}

fn next_attempt(node: &Node) -> TrainingAttempt {
    let pin = node.read(Select::Head).unwrap();
    pin.training_wire(pin.at().height + 1).unwrap().attempt
}

#[test]
fn grant_checks_capacity_before_opening_a_pin() {
    let _account = WORK_ACCOUNT_TEST
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let scratch = Scratch::new();
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1)])
        .unwrap();
    let mut node = node(&scratch.0, &table, vec![]);
    let keys = Keys::new();
    let attempt = next_attempt(&node);
    let mut stale = [
        keys.review(&node, attempt).unwrap(),
        keys.review(&node, attempt).unwrap(),
    ]
    .into_iter();
    append(&mut node, PRODUCER);
    let current = next_attempt(&node);
    let pin = node.read(Select::Head).unwrap();
    let unchanged = (pin.snapshot(), pin.ledger().ledger().root());

    for resource in [Resource::Work, Resource::Scratch] {
        let mut budget = ample_allowance();
        match resource {
            Resource::Work => budget.work = 0,
            Resource::Scratch => budget.scratch = 0,
        }
        let prior = budget;
        let current_review = keys.review(&node, current).unwrap();
        training::HEAD_READS.set(0);
        training::ANCHOR_READS.set(0);
        for anchor in [[255; 32], current.anchor] {
            let request = Request {
                anchor,
                ..keys.request(current)
            };
            assert!(matches!(
                training::review(&node, request, keys.initial.clone(), Some(&mut budget)),
                Err(Error::Capacity { resource: kind, available: 0, .. }) if kind == resource
            ));
            assert_eq!(
                (training::HEAD_READS.get(), training::ANCHOR_READS.get()),
                (0, 0)
            );
        }

        for review in [stale.next().unwrap(), current_review] {
            assert!(matches!(
                training::issue(
                    &node, review, Some(&mut budget), |_| panic!("confirmation"),
                    || false, |_| panic!("signer"), |_, _| panic!("delivery"),
                ),
                Err(Error::Capacity { resource: kind, available: 0, .. }) if kind == resource
            ));
            assert_eq!(
                (training::HEAD_READS.get(), training::ANCHOR_READS.get()),
                (0, 0)
            );
        }
        assert_eq!(budget, prior);
        let pin = node.read(Select::Head).unwrap();
        assert_eq!((pin.snapshot(), pin.ledger().ledger().root()), unchanged);
    }
}

fn fixture_funding(key: &HybridSecretKey) -> (Hash, Account) {
    let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
    let mut account = Account::with_balance(50_000_000_000);
    let id = h(HashContext::Account, &rule.encode_to_vec());
    account.auth = Some(rule);
    (id, account)
}

#[test]
fn grant_admits_one_work_unit_per_live_bounty_visit() {
    let _account = WORK_ACCOUNT_TEST
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let scratch = Scratch::new();
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1)])
        .unwrap();
    let mut node = node(&scratch.0, &table, vec![]);
    let keys = Keys::new();
    let sponsor = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    append(&mut node, PRODUCER);
    let accounts = (0u64..10_000).map(|i| {
        let id = h(HashContext::Account, &i.to_le_bytes());
        (id, Account::with_balance(1))
    });
    node.fixture_fund_accounts(accounts.chain([fixture_funding(&sponsor)]));
    let measure = |node: &Node, allowance: &mut Allowance| {
        let attempt = next_attempt(node);
        training::review(
            node,
            keys.request(attempt),
            keys.initial.clone(),
            Some(allowance),
        )
    };
    let mut allowance = ample_allowance();
    measure(&node, &mut allowance).unwrap();
    let baseline = u64::MAX - allowance.work;
    let k = 3;
    let open = (0..k)
        .map(|i| {
            let mut action = vec![22];
            nacre_ledger::BountyTerms {
                amount: 10,
                test_commitment: [i as u8; 32],
                test_cost_units: 1,
                min_gain: 1,
                open_until: 20,
                reveal_by: 21 + i,
            }
            .encode(&mut action);
            action
        })
        .collect::<Vec<_>>();
    node.fixture_post_actions(PRODUCER, &sponsor, &open)
        .unwrap();
    let pin = node.read(Select::Head).unwrap();
    let root = pin.ledger().ledger().root();
    let snapshot = pin.snapshot();
    assert_eq!(pin.ledger().ledger().promised_bounty_visits(3), k);
    assert_eq!(pin.ledger().ledger().promised_bounty_visits(21), k);
    assert_eq!(pin.ledger().ledger().promised_bounty_visits(22), k - 1);
    let limit = baseline + k;
    eprintln!("accounts=10000 open_bounties={k} baseline={baseline} required={limit}");
    for work in [limit - 1, limit, limit + 1] {
        let mut allowance = Allowance {
            work,
            ..ample_allowance()
        };
        match measure(&node, &mut allowance) {
            Ok(review) => {
                assert!(work >= limit);
                assert_eq!(review.details().0, next_attempt(&node));
                assert_eq!(allowance.work, work - limit);
            }
            Err(error) => {
                assert_eq!(work, limit - 1);
                assert!(matches!(error, Error::Capacity {
                    resource: Resource::Work, required, available
                } if required == limit && available == work));
                assert_eq!(allowance.work, work);
            }
        }
        let head = node.read(Select::Head).unwrap();
        assert_eq!(
            (head.snapshot(), head.ledger().ledger().root()),
            (snapshot, root)
        );
        assert!(
            head.ledger()
                .ledger()
                .account(keys.author)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn grants_and_delay_workers_share_the_node_account() {
    let _account = WORK_ACCOUNT_TEST
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    use mining::lifecycle::{MiningWork, WorkFailure};
    use std::{sync::mpsc, thread, time::Duration};

    let scratch = Scratch::new();
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1)])
        .unwrap();
    let mut node = node(&scratch.0, &table, vec![]);
    node.fixture_advance(5, PRODUCER).unwrap();
    let keys = Keys::new();
    let attempt = next_attempt(&node);
    let slots = || {
        let request = nacre_host::Request {
            fixed_bytes: 0,
            setup_bytes: 0,
            workers: nacre_host::available_parallelism().unwrap(),
            max_buffers: 0,
            bytes_per_buffer: 0,
        };
        node.mining_work_budget()
            .try_reserve(&request)
            .unwrap()
            .map_or(0, |held| held.workers())
    };
    let p = slots();
    assert!(p > 0);
    let mut parked = Vec::new();
    let timeout = Duration::from_secs(90);
    for active in 0..=p + 1 {
        if active > 0 {
            let mut worker = MiningWork::new(PRODUCER, None);
            let delay = worker.start(&node).unwrap().pop().unwrap();
            if active <= p {
                let scope = delay.scope.clone();
                let (ready, entered) = mpsc::channel();
                let (release, gate) = mpsc::channel();
                let handle = thread::spawn(move || {
                    assert!(matches!(
                        delay.generate(|| {
                            ready.send(()).unwrap();
                            let _ = gate.recv_timeout(timeout);
                            scope.request_stop();
                        }),
                        Err(WorkFailure::Stale)
                    ));
                });
                entered.recv_timeout(timeout).unwrap();
                parked.push((worker, release, handle));
            } else {
                assert!(matches!(
                    delay.generate(|| panic!("excess delay")),
                    Err(WorkFailure::Node(Failure::Pending))
                ));
            }
        }
        if active + 1 < p {
            continue;
        }
        let default_review = keys.review(&node, attempt);
        assert_eq!(default_review.is_ok(), active < p);
        if active >= p {
            assert!(matches!(
                default_review,
                Err(Error::HostCapacity(std::io::ErrorKind::ResourceBusy))
            ));
        }
        let review = training::review(
            &node,
            keys.request(attempt),
            keys.initial.clone(),
            Some(&mut ample_allowance()),
        )
        .unwrap();
        let confirmed = Cell::new(false);
        let result = training::issue(
            &node,
            review,
            None,
            |_| {
                confirmed.set(true);
                assert_eq!(slots(), 0);
                let mut extra = MiningWork::new(PRODUCER, None);
                let delay = extra.start(&node).unwrap().pop().unwrap();
                assert!(matches!(
                    delay.generate(|| panic!("delay entered the issuer's slot")),
                    Err(WorkFailure::Node(Failure::Pending))
                ));
                Err(Error::Cancelled)
            },
            || false,
            |_| panic!("signer"),
            |_, _| panic!("delivery"),
        );
        assert_eq!(confirmed.get(), active < p);
        if active < p {
            assert!(matches!(result, Err(Error::Cancelled)));
        } else {
            assert!(matches!(
                result,
                Err(Error::HostCapacity(std::io::ErrorKind::ResourceBusy))
            ));
        }
        eprintln!(
            "slots={p} requested={active} parked={} issuer_entered={}",
            parked.len(),
            confirmed.get()
        );
    }
    for (worker, release, handle) in parked {
        release.send(()).unwrap();
        handle.join().unwrap();
        drop(worker);
    }
    assert_eq!(slots(), p);
    assert_eq!(node.fixture_mining_retirements(), (0, 0));
}

fn stage_upgrade_dependencies(node: &Node, path: &Path, bundle: &GenesisBundle) {
    for pin in nacre_rules::ARTIFACTS {
        fs::copy(
            root().join(".local/inputs/tokenizer").join(pin.name),
            path.join("upgrades").join(pin.name),
        )
        .unwrap();
    }
    let rules = &bundle.rules;
    node.stage_upgrade_object(41, rules.hash(), &rules.encode_to_vec())
        .unwrap();
    let docs = live_documents(root()).unwrap();
    let definitions =
        nacre_rules::DEFINITION_PATHS.map(|name| fs::read(root().join("spec").join(name)).unwrap());
    for (entry, raw) in docs.formats().catalog().iter().zip(&definitions) {
        node.stage_upgrade_object(44, entry.definition, raw)
            .unwrap();
    }
    node.stage_upgrade_object(42, rules.formats, &docs.formats().encode_to_vec())
        .unwrap();
    let scorer = nacre_rules::ScorerBundle::pinned().unwrap();
    for (kind, name, id) in [
        (33, "RewardTable", rules.reward_table),
        (34, "Tokenizer", rules.tokenizer),
        (36, "Scorer", rules.scorer),
        (37, "Coefficients", nacre_rules::COEFFICIENTS_HASH),
        (38, "InverseRoot", scorer.inverse_root_id()),
    ] {
        node.stage_upgrade_object(kind, id, objects().get(name, &id).unwrap().wire())
            .unwrap();
    }
}

fn split_choice(parent: At, proposal: Hash) -> Rejection {
    let activation = parent.height + 1;
    let mut raw = vec![1, 0];
    parent.network.encode(&mut raw);
    parent.fork.encode(&mut raw);
    activation.encode(&mut raw);
    proposal.encode(&mut raw);
    let digest = (0u32..)
        .find_map(|counter| {
            let mut candidate = raw.clone();
            counter.encode(&mut candidate);
            let digest = h(HashContext::ForkId, &candidate);
            (digest[..4] != [0; 4]).then_some(digest)
        })
        .unwrap();
    Rejection {
        activation,
        parent: parent.block_id,
        proposal,
        artifact: None,
        digest,
    }
}

fn upgrade_vote_edit(node: &Node, channel: u32) -> nacre_edit::EditPayload {
    use nacre_edit::{EditPayload, Kind, Op, Origin, Recipe};

    let model = node.model().unwrap();
    let operations = ["embed_tokens.weight", "norm.weight", "lm_head.weight"]
        .into_iter()
        .map(|name| {
            let (id, tensor) = model
                .manifest()
                .tensors()
                .iter()
                .enumerate()
                .find(|(_, tensor)| tensor.name() == name)
                .unwrap();
            Op::Replace {
                dst: Region {
                    tensor_id: id as u64,
                    slot: None,
                    axes: vec![
                        Span {
                            lo: channel,
                            hi: channel + 1
                        };
                        tensor.shape().len()
                    ],
                },
                values: vec![1.0_f32.to_bits()],
            }
        })
        .collect();
    drop(model);
    EditPayload {
        kind: Kind::Replace,
        rebase: false,
        operations,
        recipe: Recipe {
            method: "test".into(),
            probes: Vec::new(),
            data: Vec::new(),
            optimizer: "none".into(),
            settings: Vec::new(),
            seed: [0; 32],
            contributor: Origin::Script {
                builder_id: "r".into(),
            },
        },
    }
}

#[test]
fn grant_checks_a_scheduled_split_and_the_new_branch() {
    let _account = WORK_ACCOUNT_TEST
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let scratch = Scratch::new();
    let table = ParameterTable::private_tiny()
        .with_values(&[
            (6, "InitialWork", 1),
            (6, "InitialTarget", 1),
            (6, "Floor", 1),
            (7, "Maturity", 25),
            (7, "FreeTrial", 1),
        ])
        .unwrap();
    let bundle = fixture_bundle(&table);
    let mut node =
        Coordinator::fixture(&scratch.0, &bundle.genesis, &table, Source, vec![]).unwrap();
    let tokenizer = nacre_text::Tokenizer::load(root().join(".local/inputs/tokenizer")).unwrap();
    node.fixture_attach_tokenizer(tokenizer).unwrap();
    let proposer = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let keys = Keys::new();
    append(&mut node, PRODUCER);
    node.fixture_fund_accounts([fixture_funding(&proposer)]);
    stage_upgrade_dependencies(&node, &scratch.0, &bundle);
    let proposal = node
        .fixture_post_upgrade(PRODUCER, &proposer, &bundle.rules)
        .unwrap();
    eprintln!("posted proposal at {}", head(&node).height);

    let window = nacre_rules::UPGRADE_WINDOW;
    node.fixture_advance(2 * window + 1, PRODUCER).unwrap();
    let trial_blocks = table.value(6, "TrialBlocks").unwrap() as u64;
    for channel in 0..2 {
        let voter = HybridSecretKey::from_seeds(&[9 + channel as u8; 32], &[11; 32]).unwrap();
        let edit = upgrade_vote_edit(&node, channel);
        node.fixture_vote_upgrade(PRODUCER, &voter, &edit).unwrap();
        eprintln!("checked signed vote at {}", head(&node).height);
        if channel == 0 {
            let next_anchor = head(&node).height + trial_blocks;
            node.fixture_advance(next_anchor, PRODUCER).unwrap();
        }
    }
    let activation = 4 * window + 1;
    node.fixture_advance(activation - 2, PRODUCER).unwrap();
    let schedule = node.upgrade_status().unwrap().unwrap();
    assert_eq!(
        (schedule.proposal, schedule.activation),
        (proposal, activation)
    );
    let old = next_attempt(&node);
    let reviewed = keys.review(&node, old).unwrap();

    append(&mut node, PRODUCER);
    let parent = head(&node);
    assert_eq!(parent.height, activation - 1);
    let choice = split_choice(parent, proposal);
    node.fixture_select_rejection(choice.clone()).unwrap();
    assert!(node.upgrade_status().unwrap().unwrap().rejecting_split);
    let blocked = TrainingAttempt {
        net: old.net,
        anchor: parent.block_id,
        start: activation,
        trial: old.trial,
    };
    assert!(matches!(
        keys.review(&node, blocked),
        Err(Error::Checked(Failure::NotFound))
    ));
    assert!(matches!(
        keys.review(&node, old),
        Err(Error::Checked(Failure::NotFound))
    ));

    let activated = node.fixture_activate_rejection(PRODUCER).unwrap();
    assert_eq!(head(&node).height, activation);
    assert_eq!(head(&node).block_id, activated);
    let fork = u32::from_le_bytes(choice.digest[..4].try_into().unwrap());
    assert_eq!(head(&node).fork, fork);
    assert!(node.upgrade_status().unwrap().is_none());
    assert!(matches!(
        keys.review(&node, old),
        Err(Error::Checked(Failure::NotFound))
    ));
    assert!(matches!(
        training::issue(
            &node,
            reviewed,
            None,
            |_| panic!("stale confirmation"),
            || false,
            |_| panic!("stale signer"),
            |_, _| panic!("stale delivery"),
        ),
        Err(Error::Changed)
    ));

    append(&mut node, PRODUCER);
    assert_eq!(
        (head(&node).height, head(&node).fork),
        (activation + 1, fork)
    );
    assert!(matches!(
        keys.review(&node, old),
        Err(Error::Checked(Failure::NotFound))
    ));
    let next = next_attempt(&node);
    assert_eq!(next.trial, 0);
    assert!(matches!(keys.review(&node, next), Err(Error::Paid)));

    // Activation resets the trial number. With FreeTrial=1 the first
    // work-only opening follows one full TrialBlocks interval on this fork.
    let first_free_anchor = activation + trial_blocks;
    node.fixture_advance(first_free_anchor, PRODUCER).unwrap();
    let pin = node.read(Select::Head).unwrap();
    let wire = pin.training_wire(first_free_anchor + 1).unwrap();
    let attempt = wire.attempt;
    assert_eq!(
        (attempt.anchor, attempt.net.fork_id(), attempt.trial),
        (pin.at().block_id, fork, 1)
    );
    let heights = nacre_rules::trials::TrialParameters::default()
        .opening_with_maturity(attempt.start, 25)
        .unwrap();
    let grant = check_approval(&node, &keys, attempt, heights, wire.authority);
    assert_eq!(grant.len(), 4502);
    eprintln!(
        "activation={activation} fork={fork} first_free_anchor={first_free_anchor} grant_bytes={}",
        grant.len()
    );
}

#[test]
fn grant_prices_configured_rejection_searches() {
    let _account = WORK_ACCOUNT_TEST
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let dir = Scratch::new();
    let table = ParameterTable::private_tiny();
    let keys = Keys::new();
    let bundle = fixture_bundle(&table);
    let at = At {
        network: bundle.genesis.network.id(),
        fork: 0,
        height: 0,
        block_id: bundle.genesis.hash(),
    };
    let mut previous = at.fork;
    let mut used = BTreeSet::from([at.fork]);
    let mut choices = Vec::new();
    // The former 16 MiB archive identity limit, framed without artifact
    // IDs. The identity has no local ceiling now, so the
    // search is priced across that old boundary as well.
    let max = ((16usize << 20) - 43) / 105;
    let mut base_work = 0;
    for count in [0, 1, 1024, max - 1, max, max + 1] {
        while choices.len() < count {
            let activation = 10_081 + 10_080 * choices.len() as u64;
            let proposal = [91; 32];
            let mut prefix = vec![1, 0];
            at.network.encode(&mut prefix);
            previous.encode(&mut prefix);
            activation.encode(&mut prefix);
            proposal.encode(&mut prefix);
            let digest = (0u32..)
                .find_map(|counter| {
                    let mut wire = prefix.clone();
                    counter.encode(&mut wire);
                    let digest = h(HashContext::ForkId, &wire);
                    let fork = u32::from_le_bytes(digest[..4].try_into().unwrap());
                    used.insert(fork).then(|| {
                        previous = fork;
                        digest
                    })
                })
                .unwrap();
            choices.push(Rejection {
                activation,
                parent: at.block_id,
                proposal,
                artifact: None,
                digest,
            });
        }
        let order = nacre_order::BlockHistory::new(
            &bundle.genesis,
            &OrderParameters::from_table(&table).unwrap(),
        )
        .unwrap()
        .with_rejections(choices.clone())
        .unwrap();
        assert_eq!(order.rejection_at(1), None);
        if count > 0 {
            for choice in [&choices[0], &choices[count / 2], &choices[count - 1]] {
                assert_eq!(order.rejection_at(choice.activation - 1), None);
                assert_eq!(order.rejection_at(choice.activation), Some(choice));
                assert_eq!(order.rejection_at(choice.activation + 1), None);
            }
        }
        let opened = Coordinator::fixture(
            &dir.0.join(count.to_string()),
            &bundle.genesis,
            &table,
            Source,
            choices.clone(),
        );
        let node = opened.unwrap();
        let attempt = next_attempt(&node);
        let mut allowance = ample_allowance();
        training::review(
            &node,
            keys.request(attempt),
            keys.initial.clone(),
            Some(&mut allowance),
        )
        .unwrap();
        let work = u64::MAX - allowance.work;
        if count == 0 {
            base_work = work;
        }
        let search = count.checked_ilog2().map_or(0, |log| u64::from(log) + 2);
        assert_eq!(work - base_work, search);
        eprintln!("choices={count} work={work} search={search}");
        for offered in [work - 1, work, work + 1] {
            let mut allowance = Allowance {
                work: offered,
                ..ample_allowance()
            };
            let result = training::review(
                &node,
                keys.request(attempt),
                keys.initial.clone(),
                Some(&mut allowance),
            );
            if offered < work {
                assert!(matches!(
                    result,
                    Err(Error::Capacity {
                        resource: Resource::Work,
                        ..
                    })
                ));
                assert_eq!(allowance.work, offered);
            } else {
                assert_eq!(result.unwrap().details().0, attempt);
                assert_eq!(allowance.work, offered - work);
            }
        }
    }
}
