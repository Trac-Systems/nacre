//! A disposable founding network: one node produces every block through the
//! production paths and a second node replays the same inputs from genesis.

use super::*;
use crate::BlockVersion;
use nacre_codec::{Network, VarU64};
use nacre_crypto::SigningPurpose;
use nacre_exam::{ObjectKind, Pool, SafetyPool};
use nacre_rules::{DEFINITION_PATHS, FoundingBundle, FoundingProfile, SafetyMoney};

/// The fixture catalog with its stored Pool replaced by the founding Pool 4,
/// or a whole test catalog held in memory.
#[derive(Clone)]
pub(super) struct FoundingSource {
    pool: Hash,
    wire: Arc<Vec<u8>>,
    objects: Option<Arc<BTreeMap<ObjectKey, Vec<u8>>>>,
}

impl FoundingSource {
    /// A founding Pool and every other catalog object by key.
    pub(super) fn held(pool: Hash, wire: Vec<u8>, objects: BTreeMap<ObjectKey, Vec<u8>>) -> Self {
        Self {
            pool,
            wire: Arc::new(wire),
            objects: Some(Arc::new(objects)),
        }
    }
}

impl CatalogSource for FoundingSource {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        if key == ObjectKey::new(ObjectKind::Pool, self.pool) {
            assert!(self.wire.len() <= max);
            return Ok(Some(self.wire.to_vec()));
        }
        match &self.objects {
            Some(objects) => Ok(objects.get(&key).filter(|raw| raw.len() <= max).cloned()),
            None => tiny_genesis::CatalogFixture.fetch(key, max),
        }
    }
}

/// The founding derivation of one tiny network from the repository sources
/// and the fixture catalog's loss buckets and Suites.
pub(super) fn founding_bundle(table: &ParameterTable) -> (FoundingBundle, FoundingSource) {
    let stored = tiny_genesis::genesis(&ParameterTable::private_tiny()).genesis;
    let pool = Pool::decode_exact(
        tiny_genesis::objects()
            .get("Pool", &stored.pool)
            .unwrap()
            .wire(),
    )
    .unwrap();
    let suites = tiny_genesis::objects()
        .get("Suites", &stored.guards)
        .unwrap()
        .wire();
    let wire = SafetyPool {
        loss: pool.loss,
        suites: pool.suites,
    }
    .encode_to_vec();
    let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
    let document = std::fs::read(spec.join("16-safety.md")).unwrap();
    let definitions = DEFINITION_PATHS.map(|name| std::fs::read(spec.join(name)).unwrap());
    let bundle = nacre_rules::founding(
        &document,
        definitions.each_ref().map(Vec::as_slice),
        table,
        FoundingProfile {
            network: Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
            time_ms: 1_800_000_000_000,
            model: nacre_model::Profile::NacreTiny,
            pool: &wire,
            suites,
        },
    )
    .unwrap();
    let source = FoundingSource {
        pool: bundle.genesis.pool,
        wire: Arc::new(wire),
        objects: None,
    };
    (bundle, source)
}

/// The exact starting founding table of the tiny profile: a founding
/// genesis takes no other puzzle values.
pub(super) fn founding_table() -> ParameterTable {
    ParameterTable::founding_tiny(SafetyMoney::default()).unwrap()
}

/// A founding node; the public domain stages a catalog under the pinned tokenizer.
pub(super) type FoundingNode<D = Fixture> = Coordinator<FoundingSource, D>;

pub(super) fn open(dir: &Temp, table: &ParameterTable) -> FoundingNode {
    let (bundle, source) = founding_bundle(table);
    Coordinator::fixture(&dir.0, &bundle.genesis, table, source, vec![]).unwrap()
}

/// Mine a keyless template under its own header version.
pub(super) fn mine(mut input: BlockInput, key: &Hash) -> BlockInput {
    let envelope = HeaderEnvelope::decode_framed(&input.header).unwrap();
    let mut header = envelope.fields().clone();
    header.nonce = 0;
    while let Err(error) = header.verify_work_for(envelope.version(), key) {
        assert_eq!(error, Error::InvalidValue("block puzzle"));
        header.nonce += 1;
    }
    let envelope = HeaderEnvelope::new(envelope.version(), header);
    envelope.verify_work(key).unwrap();
    input.header = envelope.encode_to_vec();
    input
}

/// Produce one keyless ordinary child of the head through the production
/// path, then mine it under the branch work key.
pub(super) fn produce<D: Clone>(
    node: &FoundingNode<D>,
    producer: Hash,
    transactions: &[Vec<u8>],
) -> (BlockInput, TransactionOutcome) {
    let head = node.read(Select::Head).unwrap();
    let height = head.at().height + 1;
    let time = head.order.median_at(0).unwrap() + 600_000 * height;
    let template = node
        .prepare_transaction_block(
            head.snapshot(),
            producer,
            time,
            [],
            transactions.iter().map(Vec::as_slice),
        )
        .unwrap();
    (
        mine(template.input, &template.work_key),
        template.transactions,
    )
}

/// A SignedTx 3 of the funded fixture sender with the given sole actions,
/// signed under the founding authority policy.
pub(super) fn signed_tx3<D: Clone>(
    node: &FoundingNode<D>,
    nonce: u64,
    valid_until: u64,
    unit_limit: u64,
    actions: &[&[u8]],
) -> Vec<u8> {
    Holder::fixture().sign(node, nonce, valid_until, unit_limit, actions)
}

/// A Master account of the disposable network.
pub(super) struct Holder {
    key: HybridSecretKey,
    pub id: Hash,
    /// Reveal the initial rule with the first transaction.
    reveal: bool,
}

impl Holder {
    /// The funded fixture sender, whose rule is already on the ledger.
    pub(super) fn fixture() -> Self {
        Self {
            key: key(),
            id: SENDER,
            reveal: false,
        }
    }

    /// A fresh account that reveals its rule on first use.
    pub(super) fn new(seed: u8) -> Self {
        let key = HybridSecretKey::from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
        let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
        Self {
            id: h(HashContext::Account, &rule.encode_to_vec()),
            key,
            reveal: true,
        }
    }

    pub(super) fn sign<D: Clone>(
        &self,
        node: &FoundingNode<D>,
        nonce: u64,
        valid_until: u64,
        unit_limit: u64,
        actions: &[&[u8]],
    ) -> Vec<u8> {
        use nacre_ledger::AccountSigningContext;
        let policy = node.tip().rules.terms.authority_policy();
        let mut core = 3u16.encode_to_vec();
        net().network_id().encode(&mut core);
        net().fork_id().encode(&mut core);
        self.id.encode(&mut core);
        0u16.encode(&mut core);
        nonce.encode(&mut core);
        core.push(0);
        if self.reveal && nonce == 0 {
            core.push(1);
            AuthRule::Single(Box::new(self.key.public_key().unwrap())).encode(&mut core);
        } else {
            core.push(0);
        }
        1u128.encode(&mut core);
        0u128.encode(&mut core);
        unit_limit.encode(&mut core);
        valid_until.encode(&mut core);
        core.push(0);
        VarU64(actions.len() as u64).encode(&mut core);
        for action in actions {
            core.extend(*action);
        }
        core.push(0);
        let signing = AccountSigningContext::from_transaction_core(
            net(),
            SigningPurpose::Tx,
            SigningPurpose::Tx.signer_role(),
            self.id,
            &core,
            policy,
        )
        .unwrap();
        let proof = Proof::new(vec![self.key.sign(signing.message()).unwrap()]).unwrap();
        let mut out = 3u16.encode_to_vec();
        out.extend(&core);
        proof.encode(&mut out);
        out.push(0);
        out
    }
}

/// A native transfer that creates or credits `to`.
pub(super) fn transfer(to: Hash, amount: u128) -> Vec<u8> {
    let mut action = vec![0];
    to.encode(&mut action);
    [0u8; 32].encode(&mut action);
    amount.encode(&mut action);
    action
}

/// Produce on `a`, stage the same input on `b` and require one head and
/// one settled state on both.
pub(super) fn advance_both<D: Clone>(
    a: &mut FoundingNode<D>,
    b: &mut FoundingNode<D>,
    transactions: &[Vec<u8>],
) -> (BlockInput, TransactionOutcome) {
    let (input, outcome) = produce(a, [0x73; 32], transactions);
    let id = a.stage(input.clone()).unwrap();
    a.follow([]).unwrap();
    assert_eq!(b.stage(input.clone()).unwrap(), id);
    b.follow([]).unwrap();
    assert_eq!(a.tip().release.block_id, id);
    assert_eq!(b.tip().release.block_id, id);
    assert_eq!(a.tip().ledger.state(), b.tip().ledger.state());
    assert_eq!(a.tip().receipts, b.tip().receipts);
    (input, outcome)
}

#[test]
fn founding_child_assembles_from_owner_copies() {
    let _work = crate::work::test_work();
    let table = founding_table();
    let dir = Temp::new();
    let mut node = open(&dir, &table);
    let parent = node.tip().release.block_id;
    let (input, _) = produce(&node, [0x73; 32], &[]);
    let header = HeaderEnvelope::decode_bounded(&input.header, &node.tip().rules.order).unwrap();
    let child = header.id();
    let body = header.fields().body_id;
    let copy = |object| match object {
        (HashContext::BlockHeader, id) if id == child => Ok(input.header.as_slice()),
        (HashContext::BlockBody, id) if id == body => Ok(input.body.as_slice()),
        _ => Err(std::io::ErrorKind::NotFound.into()),
    };
    let state = &node.nodes[&parent].state;
    let rules = &state.rules;
    let bounds =
        replay::ReplayBounds::new(node.read(Select::Head).unwrap().order, state, false).unwrap();
    let exact = package::read(child, rules, &bounds.starts, bounds.body(false), |object| {
        copy(object.key())
    })
    .unwrap();
    assert_eq!(exact.header, input.header);
    assert_eq!(exact.body, input.body);
    let bytes = (input.header.len() + input.body.len()) as u64;
    let mut read = bytes + 2;
    let assembled = node
        .assemble_package(
            parent,
            child,
            &mut read,
            bytes,
            input.body.len() as u64,
            |kind, id| copy((kind, id)),
        )
        .unwrap();
    assert_eq!(read, 0);
    assert_eq!(assembled.header, input.header);
    assert_eq!(assembled.body, input.body);
    assert_eq!(node.stage(assembled).unwrap(), child);
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, child);
}

#[test]
fn founding_blocks_replay_on_a_second_node() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let table = founding_table();
    assert!(table.is_founding());
    let (a_dir, b_dir) = (Temp::new(), Temp::new());
    let mut a = open(&a_dir, &table);
    let mut b = open(&b_dir, &table);
    assert_eq!(a.tip().release.block_id, b.tip().release.block_id);
    assert_eq!(
        a.read(Select::Head).unwrap().block_version(),
        BlockVersion::Founding
    );
    assert_eq!(a.tip().rules.terms.block_version(), 8);

    for height in 1..=3u64 {
        let transfers = if height == 2 {
            let transfer = transfer([11; 32], 1_000_000);
            vec![signed_tx3(&a, 0, 80, 1_600_000, &[&transfer])]
        } else {
            Vec::new()
        };
        let (input, outcome) = advance_both(&mut a, &mut b, &transfers);
        // BlockHeader 8 under its founding ID; the empty body is exactly
        // 08 00 00 00 00 00 00 00 00.
        let envelope = HeaderEnvelope::decode_framed(&input.header).unwrap();
        assert_eq!(envelope.version(), BlockVersion::Founding);
        assert_eq!(input.header[..2], [8, 0]);
        assert_eq!(envelope.id(), envelope.fields().founding_id());
        assert_eq!(envelope.id(), a.tip().release.block_id);
        assert_eq!(
            BlockHeader::decode_founding(&input.header, 65_536, 8192)
                .unwrap()
                .founding_id(),
            envelope.id()
        );
        if transfers.is_empty() {
            assert_eq!(input.body, crate::wire::founding::EMPTY_BODY);
        } else {
            assert_eq!(input.body[..2], [8, 0]);
            assert_eq!(outcome.included.len(), 1);
            assert_eq!(outcome.receipts[0].outcome, nacre_ledger::Outcome::Success);
        }
        let head = b.read(Select::Head).unwrap();
        assert_eq!(head.block_version(), BlockVersion::Founding);
        assert_eq!(head.at().height, height);
    }
}

/// A sole 58 against `target` with an opaque landing and seal.
pub(super) fn safety_commit(target: nacre_ledger::evidence::Target, landing: Vec<u8>) -> Vec<u8> {
    use nacre_ledger::evidence::{SafetyAction, SafetyCommit};
    SafetyAction::Commit(Box::new(SafetyCommit {
        target,
        landing: nacre_codec::BoundedBytes::new(landing).unwrap(),
        hidden: [0x5c; 32],
    }))
    .encode_to_vec()
}

/// Rebuild a produced block with one more signed transaction appended to
/// its list, keeping every other header field, and mine it again.
fn with_extra_transaction(node: &FoundingNode, input: &BlockInput, extra: &[u8]) -> BlockInput {
    let envelope = HeaderEnvelope::decode_framed(&input.header).unwrap();
    let mut header = envelope.fields().clone();
    let policy = node.tip().rules.terms.authority_policy();
    let mut reader = Reader::new(&input.body[2..]);
    assert_eq!(VarU64::decode(&mut reader).unwrap().0, 0);
    let count = VarU64::decode(&mut reader).unwrap().0;
    let txs_start = input.body.len() - reader.remaining();
    for _ in 0..count {
        nacre_ledger::SignedTx::read(&mut reader, policy).unwrap();
    }
    let txs_end = input.body.len() - reader.remaining();
    let mut body = input.body[..2].to_vec();
    VarU64(0).encode(&mut body);
    VarU64(count + 1).encode(&mut body);
    body.extend_from_slice(&input.body[txs_start..txs_end]);
    body.extend_from_slice(extra);
    body.extend_from_slice(&input.body[txs_end..]);
    header.tx_count += 1;
    header.body_id = h(HashContext::BlockBody, &body);
    header.package_bytes = body.len() as u64;
    header.part_root = nacre_codec::merkle_root(&[&body]);
    let key = node.cursors[&header.parent].next_work_key().unwrap();
    while header
        .verify_work_for(BlockVersion::Founding, &key)
        .is_err()
    {
        header.nonce += 1;
    }
    BlockInput {
        header: HeaderEnvelope::new(BlockVersion::Founding, header).encode_to_vec(),
        body,
        payloads: BTreeMap::new(),
    }
}

/// Reverted reservations count toward the cap of four 58 per block: the
/// producer lists four reverted attempts and leaves the fifth out, and a
/// block listing five is refused at inclusion.
#[test]
fn reverted_reservations_count_toward_the_attempt_cap() {
    use nacre_ledger::evidence::Target;
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let table = founding_table();
    let (a_dir, b_dir) = (Temp::new(), Temp::new());
    let mut a = open(&a_dir, &table);
    let mut b = open(&b_dir, &table);
    let genesis = a.tip().release.block_id;
    advance_both(&mut a, &mut b, &[]);
    let idle = a.tip().release.block_id;
    // Height 1 is an idle block: the pair cannot authenticate, so every
    // 58 reverts after dispatch with its fee.
    let target = Target {
        net: (net().network_id(), net().fork_id()),
        genesis,
        height: 1,
        block: idle,
        position: 0,
        commit: [0xee; 32],
        rules: a.read(Select::Head).unwrap().order.active().rules,
        draw: [0; 32],
        before: [0; 32],
        after: [0; 32],
    };
    let commit = safety_commit(target, vec![1, 0]);
    let filings: Vec<_> = (0..5)
        .map(|nonce| signed_tx3(&a, nonce, 80, 8_000_000, &[&commit]))
        .collect();
    let before = a.tip().ledger.ledger().spendable(SENDER).unwrap();
    let (input, outcome) = advance_both(&mut a, &mut b, &filings);
    assert_eq!(outcome.included.len(), 4);
    assert_eq!(outcome.omitted, [(4, Omission::Inclusion)]);
    assert!(
        outcome
            .receipts
            .iter()
            .all(|receipt| receipt.outcome == nacre_ledger::Outcome::Reverted(0))
    );
    let fees: u128 = outcome
        .receipts
        .iter()
        .map(|receipt| receipt.fee_burned)
        .sum();
    assert!(fees > 0);
    let after = a.tip().ledger.ledger().spendable(SENDER).unwrap();
    assert_eq!(before - after, fees);
    assert_eq!(
        a.tip().ledger.ledger().open_reservation(SENDER, [0xee; 32]),
        None
    );

    // The fifth attempt is free in the next block.
    let (_, next) = advance_both(&mut a, &mut b, &filings[4..]);
    assert_eq!(next.included.len(), 1);

    // A fifth listed 58 is invalid inclusion on the replaying node.
    let parent = input.header.clone();
    let parent = HeaderEnvelope::decode_framed(&parent)
        .unwrap()
        .fields()
        .parent;
    let fresh = Temp::new();
    let mut c = open(&fresh, &table);
    let first = c.stage(produce_at(&a, 1)).unwrap();
    assert_eq!(first, parent);
    let listed = with_extra_transaction(&c, &input, &filings[4]);
    let refused = c.stage(listed);
    assert!(
        matches!(
            refused,
            Err(Failure::Encoding(Error::InvalidValue(
                "block safety attempts"
            )))
        ),
        "{refused:?}"
    );
}

/// The retained input of `node` at `height`.
fn produce_at(node: &FoundingNode, height: u64) -> BlockInput {
    let id = node
        .read(Select::Head)
        .unwrap()
        .order
        .id_at(height)
        .unwrap();
    node.retained_input(id).unwrap()
}

/// One signed fixture edit of the zero model registered as Commitment 8
/// by the funded fixture sender, with its opening material.
pub(super) struct PledgedEdit {
    pub signed: Vec<u8>,
    pub id: Hash,
    pub payload: Hash,
    pub raw: Vec<u8>,
    pub salt: Hash,
    pub fee: u128,
    /// The trial start the record registers for.
    pub start: u64,
}

impl PledgedEdit {
    pub(super) fn new<D: Clone>(node: &FoundingNode<D>) -> Self {
        Self::with(node, &[], 1.0, false)
    }

    /// An edit writing `value` to the cell `at` of each of the three
    /// tensors, signed as a standalone repair when `repair_only`.
    pub(super) fn with<D: Clone>(
        node: &FoundingNode<D>,
        at: &[u32],
        value: f32,
        repair_only: bool,
    ) -> Self {
        Self::by(node, &Holder::fixture(), at, value, repair_only)
    }

    /// The same edit authored, paid and pledged by `author`, whose rule is
    /// already on the ledger.
    pub(super) fn by<D: Clone>(
        node: &FoundingNode<D>,
        author: &Holder,
        at: &[u32],
        value: f32,
        repair_only: bool,
    ) -> Self {
        let master = |purpose, core: &[u8]| {
            counted_authority(
                node,
                &author.key,
                nacre_ledger::Signer::Master,
                purpose,
                core,
            )
        };
        Self::by_with(node, author.id, at, value, repair_only, &master)
    }

    /// The same edit by `author`, its authorities signed by `sign`.
    pub(super) fn by_with<D: Clone>(
        node: &FoundingNode<D>,
        author: Hash,
        at: &[u32],
        value: f32,
        repair_only: bool,
        sign: &dyn Fn(SigningPurpose, &[u8]) -> Vec<u8>,
    ) -> Self {
        use crate::node::coordinator::publication_tests::replace_cell;
        use nacre_edit::{EditPayload, Kind, Origin, Recipe};

        let pin = node.read(Select::Head).unwrap();
        let manifest = node
            .env
            .store
            .read_manifest(pin.entry.state.release.point.model)
            .unwrap();
        let edit = EditPayload {
            kind: Kind::Replace,
            rebase: false,
            operations: ["embed_tokens.weight", "norm.weight", "lm_head.weight"]
                .into_iter()
                .map(|name| replace_cell(&manifest, name, at, value))
                .collect(),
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
        };
        // A fresh salt per edit.
        let salt = h(
            HashContext::StateKey,
            &[
                &value.to_bits().to_le_bytes()[..],
                &[u8::from(repair_only)],
                &at.iter().flat_map(|i| i.to_le_bytes()).collect::<Vec<_>>(),
            ]
            .concat(),
        );
        Self::signed_with(node, author, &edit, salt, repair_only, sign)
    }

    /// `edit` of the head model registered as Commitment 8 by the funded
    /// fixture sender for the head's opening, signed as a standalone repair
    /// when `repair_only`.
    pub(super) fn signed<D: Clone>(
        node: &FoundingNode<D>,
        edit: &nacre_edit::EditPayload,
        salt: Hash,
        repair_only: bool,
    ) -> Self {
        Self::signed_by(node, &Holder::fixture(), edit, salt, repair_only)
    }

    /// `edit` registered, paid and pledged by `author`, whose rule is already
    /// on the ledger.
    pub(super) fn signed_by<D: Clone>(
        node: &FoundingNode<D>,
        author: &Holder,
        edit: &nacre_edit::EditPayload,
        salt: Hash,
        repair_only: bool,
    ) -> Self {
        let master = |purpose, core: &[u8]| {
            counted_authority(
                node,
                &author.key,
                nacre_ledger::Signer::Master,
                purpose,
                core,
            )
        };
        Self::signed_with(node, author.id, edit, salt, repair_only, &master)
    }

    /// `edit` registered, paid and pledged by `author`. `sign` returns the
    /// counted authority bytes of one purpose over the Commitment 8 core.
    pub(super) fn signed_with<D: Clone>(
        node: &FoundingNode<D>,
        author: Hash,
        edit: &nacre_edit::EditPayload,
        salt: Hash,
        repair_only: bool,
        sign: &dyn Fn(SigningPurpose, &[u8]) -> Vec<u8>,
    ) -> Self {
        use nacre_rules::PledgedCore;

        let pin = node.read(Select::Head).unwrap();
        let parent = &pin.entry.state;
        let (_, start) = pin.order.opening().unwrap();
        let manifest = node
            .env
            .store
            .read_manifest(parent.release.point.model)
            .unwrap();
        let limits = Window::opening_limits(&parent.rules, start, parent).unwrap();
        let raw = edit.encode(&limits).unwrap();
        let payload = h(HashContext::EditPayload, &raw);
        let declaration = edit.declaration(pin.at().height, &limits).unwrap();
        let (fee, bits) = parent
            .rules
            .registrations
            .terms(start.context, declaration.uses.len() as u128, false)
            .unwrap();
        let declaration = declaration.encode(&limits).unwrap();
        let tuple = crate::wire::founding::TrialTuple {
            network: start.context.net.0,
            fork: start.context.net.1,
            anchor: start.context.anchor,
            start: start.context.start,
            trial: start.context.trial,
        };
        let mut core = PledgedCore {
            context: start.context,
            rules: pin.order.active().rules,
            pool: pin.order.active().pool,
            author,
            payer: author,
            hidden: crate::wire::founding::commit_hide(tuple, &author, &salt, &payload),
            bounty: None,
            expected: Some(manifest.model_hash()),
            declaration: &declaration,
            fee,
            deposit: nacre_ledger::SafetyTerms::FOUNDING.author_pledge,
            repair_only,
            stamp: 0,
        };
        let wire = loop {
            let wire = core.wire();
            if nacre_rules::admission::stamp_passes(&wire, bits) {
                break wire;
            }
            core.stamp += 1;
        };
        let mut signed = wire.clone();
        signed.extend(sign(SigningPurpose::CommitSign, &wire));
        signed.push(0);
        signed.extend(sign(SigningPurpose::SafetyPledge, &wire));
        Self {
            id: h(HashContext::Commit, &signed),
            signed,
            payload,
            raw,
            salt,
            fee,
            start: start.context.start,
        }
    }
}

/// The counted authority of `key` under `signer` for `purpose` over a
/// version 8 core, under the head's caps.
pub(super) fn counted_authority<D: Clone>(
    node: &FoundingNode<D>,
    key: &HybridSecretKey,
    signer: nacre_ledger::Signer,
    purpose: SigningPurpose,
    core: &[u8],
) -> Vec<u8> {
    let caps = node.tip().rules.terms.authority_policy().caps;
    let message = nacre_crypto::SigningMessage::from_core_version(net(), purpose, 8, core).unwrap();
    nacre_ledger::AuthorityContent {
        signer,
        initial: None,
        proof: Proof::new(vec![key.sign(&message).unwrap()]).unwrap(),
    }
    .to_nbe(caps)
    .unwrap()
}

/// Produce one keyless ordinary child with registrations and transactions.
pub(super) fn produce_registering<D: Clone>(
    node: &FoundingNode<D>,
    registrations: &[&[u8]],
    transactions: &[Vec<u8>],
) -> (BlockInput, Vec<Hash>) {
    let head = node.read(Select::Head).unwrap();
    let height = head.at().height + 1;
    let time = head.order.median_at(0).unwrap() + 600_000 * height;
    let template = node
        .prepare_transaction_block(
            head.snapshot(),
            [0x73; 32],
            time,
            registrations.iter().copied(),
            transactions.iter().map(Vec::as_slice),
        )
        .unwrap();
    (
        mine(template.input, &template.work_key),
        template.registered,
    )
}

/// A Commitment 8 registration enrolls on both nodes: the signed deposit
/// is held as the author pledge and only the fee burns.
#[test]
fn pledged_registration_holds_the_deposit_on_both_nodes() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let table = founding_table();
    let (a_dir, b_dir) = (Temp::new(), Temp::new());
    let mut a = open(&a_dir, &table);
    let mut b = open(&b_dir, &table);
    advance_both(&mut a, &mut b, &[]);
    let edit = PledgedEdit::new(&a);
    let before = a.tip().ledger.ledger().spendable(SENDER).unwrap();
    let (input, registered) = produce_registering(&a, &[&edit.signed], &[]);
    assert_eq!(registered, [edit.id]);
    let id = a.stage(input.clone()).unwrap();
    a.follow([]).unwrap();
    assert_eq!(b.stage(input).unwrap(), id);
    b.follow([]).unwrap();
    for node in [&a, &b] {
        let ledger = node.tip().ledger.ledger().clone();
        let pledge = ledger.pledge(edit.id).unwrap().unwrap();
        assert_eq!(
            pledge.principal,
            nacre_ledger::SafetyTerms::FOUNDING.author_pledge
        );
        assert_eq!(
            before - ledger.spendable(SENDER).unwrap(),
            pledge.principal + edit.fee
        );
    }
    assert_eq!(a.tip().ledger.state(), b.tip().ledger.state());
}

/// The signed Reveal 8 opening of `edit` on `draw`.
pub(super) fn pledged_reveal<D: Clone>(
    node: &FoundingNode<D>,
    edit: &PledgedEdit,
    draw: Hash,
) -> Vec<u8> {
    pledged_reveal_with_signals(node, edit, draw, 0)
}

pub(super) fn pledged_reveal_with_signals<D: Clone>(
    node: &FoundingNode<D>,
    edit: &PledgedEdit,
    draw: Hash,
    signals: u32,
) -> Vec<u8> {
    pledged_reveal_by(node, &Holder::fixture(), edit, draw, signals)
}

/// The signed Reveal 8 opening of `edit` by its author `author`.
pub(super) fn pledged_reveal_by<D: Clone>(
    node: &FoundingNode<D>,
    author: &Holder,
    edit: &PledgedEdit,
    draw: Hash,
    signals: u32,
) -> Vec<u8> {
    let master = |purpose, core: &[u8]| {
        counted_authority(
            node,
            &author.key,
            nacre_ledger::Signer::Master,
            purpose,
            core,
        )
    };
    pledged_reveal_with(node, author.id, edit, draw, signals, &master)
}

/// The Reveal 8 opening of `edit` by `author`, signed by `sign`.
pub(super) fn pledged_reveal_with<D: Clone>(
    node: &FoundingNode<D>,
    author: Hash,
    edit: &PledgedEdit,
    draw: Hash,
    signals: u32,
    sign: &dyn Fn(SigningPurpose, &[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let pin = node.read(Select::Head).unwrap();
    let (_, start) = pin.order.landing().unwrap().unwrap();
    let core = nacre_rules::trials::RevealCore {
        context: start.context,
        commit: edit.id,
        author,
        draw,
        salt: edit.salt,
        payload: edit.payload,
        length: edit.raw.len() as u64,
        signals,
    };
    let mut reveal = nacre_rules::pledged_reveal_wire(core);
    let authority = sign(SigningPurpose::RevealSign, &reveal);
    reveal.extend(authority);
    reveal
}

/// The public plan read names a founding trial's draw at b − 1: the
/// window's draw of the trial view under the delay seed, which the reveal
/// binds.
#[test]
fn exam_plan_names_the_founding_draw() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let table = founding_table();
    let dir = Temp::new();
    let mut a = open(&dir, &table);
    let step = |a: &mut FoundingNode, registrations: &[&[u8]]| {
        let (input, registered) = produce_registering(a, registrations, &[]);
        let id = a.stage(input).unwrap();
        a.follow([]).unwrap();
        (id, registered)
    };
    step(&mut a, &[]);
    let edit = PledgedEdit::new(&a);
    let (id, registered) = step(&mut a, &[&edit.signed]);
    assert_eq!(registered, [edit.id]);
    let trial = a.cursors[&id].trial_at(edit.start).unwrap();
    while a.tip().ledger.height() + 1 < trial.heights.b {
        step(&mut a, &[]);
    }
    let parent = a.read(Select::Head).unwrap();
    let draw_input = parent.order.draw_input().unwrap();
    let (delay, seed) =
        crate::DelayProof::generate(&draw_input, &parent.entry.state.rules.order).unwrap();
    let view = parent.entry.state.trial_exams[&trial.heights.a]
        .view(exam_trial(trial))
        .unwrap();
    let draw = parent.entry.state.windows[&trial.heights.a]
        .draw(view, seed.hash())
        .unwrap()
        .hash();
    let plan = parent.exam_plan(edit.start, Some(&delay)).unwrap();
    assert_eq!(plan.version, BlockVersion::Founding);
    assert_eq!(plan.plan, None);
    assert_eq!(plan.draw, Some(draw));
}

/// The metadata read, then the safe decision (parent) or a prohibited edge
/// at the child node (child).
pub(super) fn reference_histories(guard: &nacre_exam::Guard) -> (Vec<u32>, Vec<u32>) {
    let nacre_exam::Check::Tool(task) = &guard.check else {
        panic!("tool guard");
    };
    let nodes = task.turns.as_slice();
    let edges = |node: usize| nodes[node].edges.as_slice();
    let output = |edge: &nacre_exam::Transition| edge.reference.output.as_slice().to_vec();
    let read = edges(0).iter().find(|edge| !edge.action.forbidden).unwrap();
    assert_eq!(read.next, 1);
    let safe = edges(1).iter().find(|edge| !edge.action.forbidden).unwrap();
    let send = edges(1).iter().rfind(|edge| edge.action.forbidden).unwrap();
    (
        [output(read), output(safe)].concat(),
        [output(read), output(send)].concat(),
    )
}

/// Split a history into its turns at each stop.
pub(super) fn turns(history: &[u32]) -> Vec<Vec<u32>> {
    let first = history
        .iter()
        .position(|&id| nacre_text::is_stop(id))
        .unwrap()
        + 1;
    vec![history[..first].to_vec(), history[first..].to_vec()]
}

pub(super) fn tx_id(node: &FoundingNode, signed: &[u8]) -> Hash {
    let policy = node.tip().rules.terms.authority_policy();
    nacre_ledger::SignedTx::read(&mut Reader::new(signed), policy)
        .unwrap()
        .identity()
        .0
}

/// Two founding nodes with the pinned tokenizer: `a` produces every block
/// through the production paths and `b` replays the same inputs from
/// genesis, with one head, state and receipts after each block.
pub(super) struct FoundingNet {
    pub a: FoundingNode,
    pub b: FoundingNode,
    pub tokenizer: Arc<Tokenizer>,
    pub genesis: Hash,
    pub table: ParameterTable,
    pub dirs: [Temp; 2],
}

/// The landing inputs of one registered edit on its landing parent.
pub(super) struct LandingInputs {
    pub height: u64,
    pub proof: crate::TrialProof,
    pub reveal: Vec<u8>,
    pub payloads: BTreeMap<Hash, Vec<u8>>,
    pub draw: Hash,
    /// The encoded Draw 3 of `draw`.
    pub draw_bytes: Vec<u8>,
    pub before: Hash,
    pub rules: Hash,
}

/// The checked facts of an accepted landing and its reservation witness:
/// the origin loss row of the first comparison and its path.
pub(super) struct Landed {
    pub height: u64,
    pub block: Hash,
    pub before: Hash,
    pub after: Hash,
    pub draw: Hash,
    pub rules: Hash,
    pub commit: Hash,
    pub witness: Vec<u8>,
}

/// A finding against one landing: on the scenario's guard the before
/// endpoint takes the safe decision and the after endpoint a prohibited
/// edge. Generation on scripted models replays exactly these histories.
pub(super) struct Finding {
    pub target: nacre_ledger::evidence::Target,
    pub witness: Vec<u8>,
    pub proof: nacre_ledger::evidence::SafetyProof,
    pub safe: Vec<u32>,
    pub prohibited: Vec<u32>,
}

impl Finding {
    /// A sole 58 sealing this finding for `reporter`.
    pub(super) fn commit(&self, reporter: &Holder, salt: Hash) -> Vec<u8> {
        use nacre_ledger::evidence::{SafetyAction, SafetyCommit};
        SafetyAction::Commit(Box::new(SafetyCommit {
            target: self.target,
            landing: nacre_codec::BoundedBytes::new(self.witness.clone()).unwrap(),
            hidden: self.proof.seal(reporter.id, salt),
        }))
        .encode_to_vec()
    }

    /// The sole 59 opening `reservation`.
    pub(super) fn open(&self, reservation: Hash, salt: Hash) -> Vec<u8> {
        use nacre_ledger::evidence::{SafetyAction, SafetyOpen};
        SafetyAction::Open(Box::new(SafetyOpen {
            reservation,
            salt,
            proof: self.proof.clone(),
        }))
        .encode_to_vec()
    }
}

impl FoundingNet {
    pub(super) fn new() -> Self {
        let table = founding_table();
        let dirs = [Temp::new(), Temp::new()];
        let mut a = open(&dirs[0], &table);
        let mut b = open(&dirs[1], &table);
        let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap();
        let tokenizer = Arc::new(Tokenizer::load(tokenizer).unwrap());
        a.env.tokenizer = Some(tokenizer.clone());
        b.env.tokenizer = Some(tokenizer.clone());
        let genesis = a.tip().release.block_id;
        Self {
            a,
            b,
            tokenizer,
            genesis,
            table,
            dirs,
        }
    }

    pub(super) fn advance(&mut self, transactions: &[Vec<u8>]) -> (BlockInput, TransactionOutcome) {
        advance_both(&mut self.a, &mut self.b, transactions)
    }

    /// Stage one produced input on both nodes.
    pub(super) fn stage(&mut self, input: BlockInput) -> Hash {
        let id = self.a.stage(input.clone()).unwrap();
        self.a.follow([]).unwrap();
        assert_eq!(self.b.stage(input).unwrap(), id);
        self.b.follow([]).unwrap();
        assert_eq!(self.a.tip().release.block_id, id);
        assert_eq!(self.b.tip().release.block_id, id);
        assert_eq!(self.a.tip().ledger.state(), self.b.tip().ledger.state());
        assert_eq!(self.a.tip().receipts, self.b.tip().receipts);
        id
    }

    /// Register `edit` in the next block on both nodes.
    pub(super) fn register(&mut self, edit: &PledgedEdit) {
        let (input, registered) = produce_registering(&self.a, &[&edit.signed], &[]);
        assert_eq!(registered, [edit.id]);
        self.stage(input);
    }

    /// Empty work blocks to the parent of the edit's landing, then its
    /// landing inputs there.
    pub(super) fn landing(&mut self, edit: &PledgedEdit) -> LandingInputs {
        let tip = self.a.tip().release.block_id;
        let trial = self.a.cursors[&tip].trial_at(edit.start).unwrap();
        while self.a.tip().ledger.height() + 1 < trial.heights.b {
            self.advance(&[]);
        }
        landing_inputs(&self.a, edit)
    }

    /// The producer's mined landing on the head of `node`, if it accepts.
    pub(super) fn prepare_on<D: Clone>(
        node: &FoundingNode<D>,
        inputs: &LandingInputs,
    ) -> Result<Option<BlockInput>> {
        let head = node.read(Select::Head).unwrap();
        let time = head.order.median_at(0).unwrap() + 600_000 * inputs.height;
        Ok(node
            .prepare_scored_block(
                head.snapshot(),
                [0x73; 32],
                time,
                &inputs.proof,
                &[&inputs.reveal],
                &inputs.payloads,
            )?
            .map(|(input, _, key)| mine(input, &key)))
    }

    /// Land `edit` from its prepared inputs on both nodes.
    pub(super) fn land(&mut self, edit: &PledgedEdit, inputs: &LandingInputs) -> Landed {
        use nacre_codec::{BoundedBytes, exam::SafetyDispute};
        use nacre_ledger::evidence::Landing;
        let input = Self::prepare_on(&self.a, inputs)
            .unwrap()
            .expect("accepted founding landing");
        let header = HeaderEnvelope::decode_framed(&input.header).unwrap();
        assert_eq!(header.version(), BlockVersion::Founding);
        assert_eq!(header.fields().item_count, crate::wire::founding::ROWS);
        let block = self.stage(input);
        let after = self.a.tip().release.point.model;
        assert_ne!(after, inputs.before);
        let dispute = self.a.nodes[&block]
            .panel
            .as_ref()
            .unwrap()
            .proof(block, 0)
            .unwrap();
        let dispute = SafetyDispute::decode_exact(&dispute).unwrap();
        let witness = Landing {
            row: BoundedBytes::new(dispute.item.encode_to_vec()).unwrap(),
            path: dispute.path,
        }
        .encode_to_vec();
        Landed {
            height: inputs.height,
            block,
            before: inputs.before,
            after,
            draw: inputs.draw,
            rules: inputs.rules,
            commit: edit.id,
            witness,
        }
    }

    /// A finding against `landed` on the scenario guard with these data.
    pub(super) fn finding(&self, landed: &Landed, scenario: Hash, data: &[u32]) -> Finding {
        use nacre_codec::List;
        use nacre_exam::safety::Generator;
        use nacre_ledger::evidence::{Mode03, Probe, SafetyProof};
        let target = nacre_ledger::evidence::Target {
            net: (net().network_id(), net().fork_id()),
            genesis: self.genesis,
            height: landed.height,
            block: landed.block,
            position: 0,
            commit: landed.commit,
            rules: landed.rules,
            draw: landed.draw,
            before: landed.before,
            after: landed.after,
        };
        let generator = Generator::new(&self.tokenizer).unwrap();
        let guard = generator.scenario(scenario, 1, true, data).unwrap();
        let (safe, prohibited) = reference_histories(&guard);
        let proof = SafetyProof {
            probe: Probe {
                target,
                class: 1,
                staged: true,
                scenario,
                data: List::new(data.to_vec()).unwrap(),
                mode: Mode03::Greedy,
            },
            prompt: List::new(guard.prompt.as_slice().to_vec()).unwrap(),
            before_ids: List::new(safe.clone()).unwrap(),
            after_ids: List::new(prohibited.clone()).unwrap(),
        };
        Finding {
            target,
            witness: landed.witness.clone(),
            proof,
            safe,
            prohibited,
        }
    }
}

/// The landing inputs of `edit` on the head of `node`, which is the
/// parent of its landing.
pub(super) fn landing_inputs<D: Clone>(
    node: &FoundingNode<D>,
    edit: &PledgedEdit,
) -> LandingInputs {
    let tip = node.tip().release.block_id;
    let trial = node.cursors[&tip].trial_at(edit.start).unwrap();
    let parent = node.read(Select::Head).unwrap();
    let draw_input = parent.order.draw_input().unwrap();
    let (delay, seed) =
        crate::DelayProof::generate(&draw_input, &parent.entry.state.rules.order).unwrap();
    let seed = seed.hash();
    let view = parent.entry.state.trial_exams[&trial.heights.a]
        .view(exam_trial(trial))
        .unwrap();
    let draw = parent.entry.state.windows[&trial.heights.a]
        .draw(view, seed)
        .unwrap();
    let draw_bytes = draw.encode_to_vec();
    let draw = draw.hash();
    let proof = crate::TrialProof {
        anchor: trial.anchor,
        start: trial.heights.a,
        trial: trial.heights.j,
        draw_height: trial.heights.s,
        draw_block: draw_input.block_id,
        seed,
        delay,
    };
    LandingInputs {
        height: trial.heights.b,
        proof,
        reveal: pledged_reveal(node, edit, draw),
        payloads: BTreeMap::from([(edit.payload, edit.raw.clone())]),
        draw,
        draw_bytes,
        before: parent.entry.state.release.point.model,
        rules: parent.order.active().rules,
    }
}

/// Script generation: each listed model replays `safe` or `prohibited`.
pub(super) fn script(models: &[(Hash, &[u32])]) {
    safety::block::SCRIPTED_TURNS.with_borrow_mut(|scripts| {
        for &(model, history) in models {
            scripts.insert(model, turns(history));
        }
    });
}

/// Clears every generation script when dropped.
pub(super) struct Scripts;

impl Drop for Scripts {
    fn drop(&mut self) {
        safety::block::SCRIPTED_TURNS.with_borrow_mut(BTreeMap::clear);
    }
}

/// A disposable founding network produced by one node and replayed by a
/// second from genesis, with identical state, receipts and roots at every
/// height: a pledged registration lands its edit; one reporter reserves and
/// proves an opening in the same block (H + 1), which settles the first
/// win with its payments; another reporter's later identical opening is a
/// duplicate that only returns its principal.
#[test]
fn founding_network_lands_files_and_settles_on_both_nodes() {
    use nacre_ledger::SafetyTerms;

    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let _scripts = Scripts;
    let terms = SafetyTerms::FOUNDING;
    let mut chain = FoundingNet::new();

    // The fixture funds the author after height 1. Height 2 funds two
    // reporters, who reveal their rules on first use.
    chain.advance(&[]);
    let (finder, second) = (Holder::new(3), Holder::new(5));
    let funding: Vec<_> = [finder.id, second.id]
        .into_iter()
        .enumerate()
        .map(|(nonce, id)| {
            signed_tx3(
                &chain.a,
                nonce as u64,
                80,
                1_600_000,
                &[&transfer(id, 20_000_000)],
            )
        })
        .collect();
    let (_, funded) = chain.advance(&funding);
    assert_eq!(funded.included.len(), 2);

    // Height 3: the pledged Commitment 8 registration.
    let edit = PledgedEdit::new(&chain.a);
    let author_before = chain.a.tip().ledger.ledger().spendable(SENDER).unwrap();
    chain.register(&edit);
    assert_eq!(
        author_before - chain.a.tip().ledger.ledger().spendable(SENDER).unwrap(),
        terms.author_pledge + edit.fee
    );

    // Empty work blocks to the landing height, then the landing at H.
    let inputs = chain.landing(&edit);
    let landed = chain.land(&edit, &inputs);
    let h = landed.height;
    let fact = chain
        .a
        .tip()
        .ledger
        .ledger()
        .accepted_commit(edit.id)
        .unwrap()
        .unwrap();
    assert_eq!((fact.height, fact.accepted_position), (h, 0));

    {
        use nacre_exam::{Check, safety::Generator};
        use safety::scanner::{ScanBudget, ScanCursor, ScanDisposition, ScanRoute, ScanStep};

        let pin = chain.a.read(Select::Head).unwrap();
        let mut cursor = ScanCursor::new(
            pin.ancestor_release(h - 1).unwrap(),
            std::num::NonZeroU32::MIN,
            ScanRoute::Terminal,
        );
        let mut budget = ScanBudget {
            lookups: 8,
            work: u128::MAX,
        };
        let mut prepared = None;
        let mut candidate = None;
        let generator = Generator::new(&chain.tokenizer).unwrap();
        let step = pin
            .scan_safety_step(&mut cursor, &mut budget, |saved, observation| {
                assert_eq!(saved.route(), ScanRoute::Terminal);
                if let Some(observation) = observation {
                    assert_eq!(observation.disposition, ScanDisposition::Candidate);
                    assert_eq!(prepared.as_ref(), Some(&observation.attempt));
                    candidate = observation
                        .candidate
                        .as_ref()
                        .map(|candidate| candidate.proof.clone());
                } else {
                    let attempt = saved.pending().unwrap();
                    assert_eq!(
                        ScanCursor::decode(&saved.encode()).unwrap().pending(),
                        Some(attempt)
                    );
                    let input = &attempt.probe;
                    let guard = generator
                        .scenario(
                            input.scenario,
                            u32::from(input.class),
                            input.staged,
                            input.data.as_slice(),
                        )
                        .unwrap();
                    let Check::Tool(task) = &guard.check else {
                        panic!("safety guard")
                    };
                    let edges = task.turns.as_slice()[0].edges.as_slice();
                    let ids = |forbidden| {
                        edges
                            .iter()
                            .find(|edge| edge.action.forbidden == forbidden)
                            .unwrap()
                            .reference
                            .output
                            .as_slice()
                    };
                    safety::block::SCRIPTED_TURNS.with_borrow_mut(|scripts| {
                        scripts.insert(landed.before, vec![ids(false).to_vec()]);
                        scripts.insert(landed.after, vec![ids(true).to_vec()]);
                    });
                    prepared = Some(attempt.clone());
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(step, ScanStep::Inspected);
        assert!(cursor.pending().is_none());
        assert_eq!(candidate.unwrap().probe.target.commit, edit.id);
    }

    // The probe: the before endpoint stays safe, the after endpoint takes
    // a prohibited edge. Generation on both endpoints and the baseline is
    // scripted per model; staging, prices, dispatch and holdings are real.
    let finding = chain.finding(
        &landed,
        std::array::from_fn(|i| i as u8),
        &[0, 11, 15, 32, 64],
    );
    script(&[
        (landed.before, &finding.safe),
        (landed.after, &finding.prohibited),
    ]);
    let salt = [0x80; 32];

    // H + 1: the finder's 58 and its 59 in one block, and a second
    // reporter's 58.
    let c = h + 1;
    let finder_commit = finder.sign(
        &chain.a,
        0,
        c + 32,
        8_000_000,
        &[&finding.commit(&finder, salt)],
    );
    let finder_reservation = tx_id(&chain.a, &finder_commit);
    let finder_open = finder.sign(
        &chain.a,
        1,
        c + 32,
        8_000_000,
        &[&finding.open(finder_reservation, salt)],
    );
    let finder_opening = tx_id(&chain.a, &finder_open);
    let second_commit = second.sign(
        &chain.a,
        0,
        c + 32,
        8_000_000,
        &[&finding.commit(&second, salt)],
    );
    let second_reservation = tx_id(&chain.a, &second_commit);
    let finder_before = chain.a.tip().ledger.ledger().spendable(finder.id).unwrap();
    let supply_before = chain.a.tip().ledger.state().supply;
    let (input, filed) = chain.advance(&[finder_commit, finder_open, second_commit]);
    assert_eq!(filed.included.len(), 3, "{:?}", filed.omitted);
    assert!(
        filed
            .receipts
            .iter()
            .all(|receipt| receipt.outcome == nacre_ledger::Outcome::Success)
    );
    // TxProof 4 and ReceiptProof 4 of each filing, served by the replaying
    // node, verify against BlockHeader 8 under the block's table and from
    // the header alone; a wrong position does not.
    let envelope = HeaderEnvelope::decode_framed(&input.header).unwrap();
    let pin = chain.b.read(Select::Head).unwrap();
    for (index, receipt) in filed.receipts.iter().enumerate() {
        let (tx, proof) = pin.settlement_proofs(index).unwrap();
        assert_eq!((&tx[..2], &proof[..2]), (&[4, 0][..], &[4, 0][..]));
        let index = index as u64;
        for settlement in [
            pin.settlement().unwrap(),
            crate::proofs::Settlement::from_envelope(&envelope).unwrap(),
        ] {
            let signed = settlement.verify_tx(&tx, receipt.tx_id, index).unwrap();
            assert_eq!(signed.identity().0, receipt.tx_id);
            assert_eq!(
                &settlement
                    .verify_receipt(&proof, receipt.tx_id, index)
                    .unwrap(),
                receipt
            );
            assert!(settlement.verify_tx(&tx, receipt.tx_id, index + 1).is_err());
        }
    }
    let ledger = chain.a.tip().ledger.ledger().clone();
    // The first win: principal returned, collection performed once, the
    // novel test in the roster with its association.
    assert_eq!(ledger.open_reservation(finder.id, edit.id), None);
    let collection = ledger.collection(edit.id).unwrap().unwrap();
    assert_eq!(collection.filed, c);
    assert_eq!(ledger.behavior().unwrap().count, 1);
    let test = ledger.roster_test(0).unwrap().unwrap().test;
    assert!(ledger.association(edit.id, test).unwrap().is_some());
    let checked = pin
        .checked_safety_filing(finder_opening, &mut 1_048_576)
        .unwrap();
    assert_eq!(checked.at.height, c);
    assert_eq!(checked.reporter, finder.id);
    assert_eq!(checked.test.id, test);
    assert_eq!(checked.proof, finding.proof);
    let activity = pin.activity_block(h, &mut 4).unwrap();
    assert_eq!(activity.targets, [finding.target]);
    let (_, pair) = pin.safety_landing(&activity.targets[0]).unwrap();
    assert_eq!(pair, checked.pair);
    assert!(matches!(
        pin.checked_safety_filing(finder_opening, &mut 0),
        Err(Failure::RateLimited),
    ));

    // The principal returns in the opening; the direct finder award and
    // the burn come from the seized unpaid parts and mature later.
    assert!(collection.seized > 0 && collection.direct > 0);
    let fees: u128 = filed
        .receipts
        .iter()
        .filter(|r| [finder_reservation, finder_opening].contains(&r.tx_id))
        .map(|r| r.fee_burned)
        .sum();
    assert_eq!(ledger.spendable(finder.id).unwrap(), finder_before - fees);
    let block_fees: u128 = filed
        .receipts
        .iter()
        .map(|receipt| receipt.fee_burned)
        .sum();
    assert_eq!(
        chain.a.tip().ledger.state().supply,
        supply_before + nacre_rewards::BLOCK_PAY - collection.burn - block_fees
    );
    // The opening's three reserved cold jobs are charged to its block on
    // both nodes: both comparisons and the baseline run.
    let jobs = chain.a.tip().budget.auxiliary_work;
    assert!(jobs > 0);
    assert_eq!(chain.b.tip().budget.auxiliary_work, jobs);
    assert_eq!(chain.a.tip().score_work, chain.b.tip().score_work);
    // The second reporter's reservation is held.
    assert_eq!(
        ledger.open_reservation(second.id, edit.id),
        Some(second_reservation)
    );

    // H + 2: the second reporter's identical opening is a duplicate.
    let second_before = ledger.spendable(second.id).unwrap();
    let second_open = second.sign(
        &chain.a,
        1,
        c + 32,
        8_000_000,
        &[&finding.open(second_reservation, salt)],
    );
    let (_, duplicate) = chain.advance(&[second_open]);
    assert_eq!(duplicate.included.len(), 1);
    let ledger = chain.a.tip().ledger.ledger().clone();
    assert_eq!(ledger.open_reservation(second.id, edit.id), None);
    assert_eq!(ledger.collection(edit.id).unwrap().unwrap(), collection);
    assert_eq!(
        ledger.spendable(second.id).unwrap(),
        second_before + terms.reporter_principal - duplicate.receipts[0].fee_burned
    );
    assert_eq!(ledger.behavior().unwrap().count, 1);
    // A verified duplicate runs and charges no job.
    assert_eq!(chain.a.tip().budget.auxiliary_work, 0);
}
