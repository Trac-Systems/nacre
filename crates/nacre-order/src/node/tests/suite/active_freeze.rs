//! Ordinary active heights after the staged activation freeze the
//! checked Plan and registry of their parent. A policy-1 scored landing
//! built by the Rust producer replays end to end.
use super::super::*;
use super::transition_selection::activated;
use crate::node::policy1::{
    close::OutcomeClock,
    produce::{self, Terms},
};
use crate::node::replay::DERIVED_HEADER;
use crate::{BlockVersion, HeaderEnvelope};
use nacre_codec::{VarU64, merkle_root, merkle_root_iter};
use nacre_ledger::{AccountSigningContext, AuthRule, AuthorityContent, Proof, Signer};
use nacre_rules::{
    admission::{CommitmentCore, stamp_passes},
    trials::{RevealCore, TrainingVersion, hiding_preimage_for},
};

const ACTIVE: TrainingVersion = TrainingVersion::Active;

#[test]
fn ordinary_active_starts_freeze_the_installed_plan() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, active) = activated(&dir);
    let installed = node.nodes[&active].state.upgrades.outcome().clone();
    let (registry, plan) = installed.terms().expect("installed outcome clock");
    assert!(plan.scale() == 0 && plan.levels().iter().all(|&level| level == 0));
    assert!(node.nodes[&active].state.windows.is_empty());

    let input = ordinary(&node, active, 1, &[]).unwrap();
    assert_eq!(&input.body[..2], &[7, 0]);
    let child = node.stage(input).unwrap();
    let entry = &node.nodes[&child];
    assert_eq!(
        entry.block.as_ref().unwrap().version(),
        BlockVersion::Active
    );
    let first = Arc::clone(entry.state.windows[&6].outcome().expect("policy-1 start"));
    assert_eq!(first.plan(), plan);
    assert_eq!(first.registry(), registry);
    assert_eq!(first.context().anchor, active);
    assert_eq!(first.heights().start, 6);
    assert_eq!(
        first.capacity(),
        node.nodes[&active].state.capacity.exponents()
    );
    assert_eq!(entry.state.windows[&6].anchor().block_id, active);

    // Each later start freezes its own anchor; earlier starts keep theirs.
    let next = node.stage(ordinary(&node, child, 1, &[]).unwrap()).unwrap();
    let windows = &node.nodes[&next].state.windows;
    assert!(Arc::ptr_eq(windows[&6].outcome().unwrap(), &first));
    let second = windows[&7].outcome().unwrap();
    assert_eq!(second.context().anchor, child);
    assert_eq!(second.plan(), plan);

    // An active parent without a checked Plan waits: no start derives a
    // Plan from the registry alone.
    let order = node.cursors[&next].clone();
    let mut parent = (*node.nodes[&next].state).clone();
    parent.upgrades.set_test_outcome(OutcomeClock::default());
    let input = ordinary(&node, next, 1, &[]).unwrap();
    let replay = node.env.replay(
        &node.service_branch(&order),
        &parent,
        &input,
        &mut node.source.clone(),
        &node.inputs,
        None,
        capacity::MemoryAllowance::new(Some(u128::MAX)),
    );
    assert!(
        matches!(replay, Err(Failure::Pending)),
        "{:?}",
        replay.err()
    );
    let id = crate::HeaderEnvelope::decode_bounded(&input.header, &order.active().parameters)
        .unwrap()
        .id();
    assert_eq!(node.stage(input).unwrap(), id);
}

/// Load the pinned tokenizer into the node: replay checks the guard
/// histories of an active landing with it and waits without it.
pub(super) fn with_tokenizer<S: CatalogSource + Clone>(node: &mut Coordinator<S, Fixture>) {
    let dir = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("pinned tokenizer");
    let tokenizer = nacre_text::Tokenizer::load(&dir).unwrap();
    node.env.tokenizer = Some(Arc::new(tokenizer));
}

/// Mine an active header on the branch's next work key.
fn mine_active(order: &BlockHistory, mut header: BlockHeader) -> Vec<u8> {
    let key = order.next_work_key().unwrap();
    header.nonce = 0;
    loop {
        match header.verify_work_for(BlockVersion::Active, &key) {
            Ok(()) => break,
            Err(Error::InvalidValue("block puzzle")) => header.nonce += 1,
            Err(error) => panic!("fixture work: {error}"),
        }
    }
    HeaderEnvelope::new(BlockVersion::Active, header).encode_to_vec()
}

/// The landing fields of a scored body: rows, root, gain and child model.
pub(super) struct Scored {
    pub(super) count: u64,
    pub(super) root: Hash,
    pub(super) gain: u64,
    pub(super) model: Hash,
}

/// Mine `body` on `parent` with the header commitments that replay derives
/// for it. The time, producer and body come from the fixture. The State,
/// transaction and model commitments come from the real replay.
pub(super) fn seal<S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    parent: Hash,
    body: Vec<u8>,
    payloads: BTreeMap<Hash, Vec<u8>>,
    scored: Option<Scored>,
) -> BlockInput {
    let order = &node.cursors[&parent];
    let draft = ordinary(node, parent, 1, &[]).unwrap();
    let mut header = HeaderEnvelope::decode_bounded(&draft.header, &order.active().parameters)
        .unwrap()
        .fields()
        .clone();
    let mut package = body.clone();
    package.extend(payloads.values().flatten());
    header.body_id = h(HashContext::BlockBody, &body);
    header.package_bytes = package.len() as u64;
    header.part_root = merkle_root_iter(package.chunks(1 << 20));
    if let Some(scored) = scored {
        header.item_count = scored.count;
        header.item_root = scored.root;
        header.gain = scored.gain;
        header.model = scored.model;
        header.last_target = order.demand().unwrap();
        header.improvements += 1;
    }
    let mut input = BlockInput {
        header: mine_active(order, header),
        body,
        payloads,
    };
    DERIVED_HEADER.set(Some(Vec::new()));
    let replay = node.env.replay(
        &node.service_branch(order),
        &node.nodes[&parent].state,
        &input,
        &mut node.source.clone(),
        &node.inputs,
        None,
        capacity::MemoryAllowance::new(Some(u128::MAX)),
    );
    let core = DERIVED_HEADER.take().unwrap();
    assert!(
        matches!(replay, Err(Failure::Pending)) && !core.is_empty(),
        "header derivation: {:?}",
        replay.err()
    );
    let mut wire = core;
    wire.extend([0; 17]);
    let header = HeaderEnvelope::decode_bounded(&wire, &order.active().parameters)
        .unwrap()
        .fields()
        .clone();
    input.header = mine_active(order, header);
    input
}

/// One v7 registration of the landing fixture edit for the start opened by
/// the child of `parent`.
pub(super) struct Registered {
    key: HybridSecretKey,
    author: Hash,
    salt: Hash,
    raw: Vec<u8>,
    commit: Hash,
    payload: Vec<u8>,
}

fn authority(
    net: Net,
    key: &HybridSecretKey,
    purpose: SigningPurpose,
    author: Hash,
    core: &[u8],
    caps: nacre_ledger::AuthorityCaps,
) -> Vec<u8> {
    let signing = AccountSigningContext::from_training_core(
        net,
        purpose,
        purpose.signer_role(),
        author,
        core,
        ACTIVE,
    )
    .unwrap();
    AuthorityContent {
        signer: Signer::Master,
        initial: Some(AuthRule::Single(Box::new(key.public_key().unwrap()))),
        proof: Proof::new(vec![key.sign(signing.message()).unwrap()]).unwrap(),
    }
    .to_content(caps)
    .unwrap()
}

pub(super) fn register<S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    parent: Hash,
) -> Registered {
    use crate::node::coordinator::publication_tests::replace_cell;
    use nacre_edit::{EditPayload, Kind, Origin, Recipe};

    let order = &node.cursors[&parent];
    let state = &node.nodes[&parent].state;
    let (_, start) = order.opening().unwrap();
    let net = Net::new(start.context.net.0, start.context.net.1).unwrap();
    let key = HybridSecretKey::from_seeds(&[7; 32], &[8; 32]).unwrap();
    let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
    let author = h(HashContext::Account, &rule.encode_to_vec());
    let manifest = node
        .env
        .store
        .read_manifest(state.release.point.model)
        .unwrap();
    // Greedy ID 0 stays the choice on every prefix (the scored producer's
    // landing fixture edit).
    let edit = EditPayload {
        kind: Kind::Replace,
        rebase: false,
        operations: ["embed_tokens.weight", "norm.weight", "lm_head.weight"]
            .into_iter()
            .map(|name| replace_cell(&manifest, name, &[], 1.0))
            .collect(),
        recipe: Recipe {
            method: "test".into(),
            probes: Vec::new(),
            data: Vec::new(),
            optimizer: "none".into(),
            settings: Vec::new(),
            seed: [0; 32],
            contributor: Origin::Script {
                builder_id: "integ2".into(),
            },
        },
    };
    let limits = Window::opening_limits(&state.rules, start, state).unwrap();
    let payload = edit.encode(&limits).unwrap();
    let digest = h(HashContext::EditPayload, &payload);
    let declaration = edit
        .declaration(state.release.point.height, &limits)
        .unwrap();
    let (fee, bits) = state
        .rules
        .registrations
        .terms(start.context, declaration.uses.len() as u128, false)
        .unwrap();
    let declared = declaration.encode(&limits).unwrap();
    let salt = [9; 32];
    let mut core = CommitmentCore {
        context: start.context,
        rules: order.active().rules,
        pool: order.active().pool,
        author,
        payer: author,
        hidden: h(
            HashContext::CommitHide,
            &hiding_preimage_for(start.context, author, salt, digest, ACTIVE),
        ),
        bounty: None,
        expected: Some(manifest.model_hash()),
        declaration: &declared,
        fee,
        stamp: 0,
    };
    let wire = loop {
        let wire = core.wire_for(ACTIVE);
        if stamp_passes(&wire, bits) {
            break wire;
        }
        core.stamp += 1;
    };
    let caps = state.rules.terms.authority_policy().caps;
    let signed = authority(net, &key, SigningPurpose::CommitSign, author, &wire, caps);
    let mut raw = wire;
    VarU64(signed.len() as u64).encode(&mut raw);
    raw.extend(signed);
    raw.push(0);
    Registered {
        key,
        author,
        salt,
        commit: h(HashContext::Commit, &raw),
        raw,
        payload,
    }
}

/// The v7 registration block for the start its own height opens.
pub(super) fn enrollment<S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    parent: Hash,
    registered: &Registered,
) -> BlockInput {
    let mut body = vec![7, 0, 1];
    body.extend(&registered.raw);
    body.extend([0, 0, 0, 0]);
    seal(node, parent, body, BTreeMap::new(), None)
}

/// A produced landing with the producer's measured statistics.
pub(super) struct Landing {
    pub(super) input: BlockInput,
    pub(super) quality: i64,
    pub(super) se: u64,
    pub(super) plan: Vec<u8>,
}

pub(super) fn checked_template<S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    parent: Hash,
    registered: &Registered,
) -> Result<BlockInput> {
    let order = &node.cursors[&parent];
    let state = &node.nodes[&parent].state;
    let (trial, start) = order.landing()?.expect("landing height");
    let frozen = state.windows[&trial.heights.a].outcome().unwrap();
    let draw_input = order.draw_input_at(trial.heights.a)?;
    let (delay, seed) = crate::DelayProof::generate(&draw_input, &state.rules.order)?;
    let seed = seed.hash();
    let view = state.trial_exams[&trial.heights.a]
        .view(state.windows[&trial.heights.a].exam_trial())
        .unwrap();
    let draw = view.draw_with_plan(seed, frozen.plan()).unwrap();
    let (core, signed) = landing_reveal(state, start.context, registered, draw.hash());
    let mut reveal = core;
    VarU64(signed.len() as u64).encode(&mut reveal);
    reveal.extend(signed);
    let payloads = BTreeMap::from([(
        h(HashContext::EditPayload, &registered.payload),
        registered.payload.clone(),
    )]);
    let proof = crate::TrialProof {
        anchor: trial.anchor,
        start: trial.heights.a,
        trial: trial.heights.j,
        draw_height: trial.heights.s,
        draw_block: draw_input.block_id,
        seed,
        delay,
    };
    let snapshot = node.read(Select::Head)?.snapshot();
    assert_eq!(snapshot.head.block_id, parent);
    let time = order.median_at(0)? + 600_000 * trial.heights.b;
    let (mut input, _, _) = node
        .prepare_scored_block(snapshot, [1; 32], time, &proof, &[&reveal], &payloads)?
        .expect("qualifying landing template");
    let header = HeaderEnvelope::decode_framed(&input.header)?
        .fields()
        .clone();
    input.header = mine_active(order, header);
    Ok(input)
}

fn landing_reveal<D>(
    state: &Snapshot<D>,
    context: nacre_rules::trials::TrainingContext,
    registered: &Registered,
    draw: Hash,
) -> (Vec<u8>, Vec<u8>) {
    let core = RevealCore {
        context,
        commit: registered.commit,
        author: registered.author,
        draw,
        salt: registered.salt,
        payload: h(HashContext::EditPayload, &registered.payload),
        length: registered.payload.len() as u64,
        signals: 0,
    }
    .wire_for(ACTIVE);
    let net = Net::new(context.net.0, context.net.1).unwrap();
    let caps = state.rules.terms.authority_policy().caps;
    let signed = authority(
        net,
        &registered.key,
        SigningPurpose::RevealSign,
        registered.author,
        &core,
        caps,
    );
    (core, signed)
}

/// The policy-1 landing of the registered edit on the landing parent. The
/// Rust producer core streams the rows, statistics and credited claim.
pub(super) fn landing<S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    parent: Hash,
    registered: &Registered,
    scratch: &Path,
) -> Landing {
    let order = &node.cursors[&parent];
    let state = &node.nodes[&parent].state;
    let (trial, start) = order.landing().unwrap().expect("landing height");
    let window = &state.windows[&trial.heights.a];
    let frozen = window.outcome().expect("policy-1 start");
    let draw_input = order.draw_input_at(trial.heights.a).unwrap();
    let (delay, seed) = crate::DelayProof::generate(&draw_input, &state.rules.order).unwrap();
    let seed = seed.hash();
    let view = state.trial_exams[&trial.heights.a]
        .view(window.exam_trial())
        .unwrap();
    let draw = view.draw_with_plan(seed, frozen.plan()).unwrap();
    let draw_id = draw.hash();
    let (core, signed) = landing_reveal(state, start.context, registered, draw_id);

    let parent_manifest = node
        .env
        .store
        .read_manifest(state.release.point.model)
        .unwrap();
    let (effective, envelope) = window
        .landing_limits(
            state,
            &parent_manifest,
            0,
            replay::score_envelope(state, Exponents::default(), Exponents::default(), 0).unwrap(),
        )
        .unwrap();
    let (manifests, _) = window
        .preview(
            &node.env,
            state,
            registered.commit,
            &registered.payload,
            (effective, envelope),
        )
        .unwrap();
    let store = &node.env.store;
    let pins: Vec<_> = manifests
        .iter()
        .map(|manifest| {
            let mut release = state.release;
            release.point.model = store.put_manifest(manifest).unwrap();
            store.pin(&release, |_| Ok(())).unwrap()
        })
        .collect();
    let jobs = scoring::DrawJobs::load(view, draw, &mut node.source.clone()).unwrap();
    let cancellation = nacre_scorer::allowance::Cancellation::default();
    let terms = Terms {
        rules: &state.rules,
        source: &capacity::Host,
        tokenizer: node.env.tokenizer.as_deref(),
        cancellation: &cancellation,
        scratch,
        parent: state.release.point.model,
        minimum: state.ledger.state().minimum,
        demand: order.demand().unwrap(),
        slots: 1,
        score_budget: u128::MAX,
        positions: 0,
        effective: Default::default(),
        progress: None,
    };
    let mut produced = produce::produce(&jobs, &pins, &terms, |_, _| {})
        .unwrap()
        .expect("qualifying landing prefix");
    let [claim] = produced.claims.as_slice() else {
        panic!("one credited claim");
    };
    let claim = *claim;
    let [statistics] = produced.statistics.as_slice() else {
        panic!("one measured comparison");
    };
    let (quality, se) = (statistics.quality, statistics.se);
    assert_eq!(quality, claim.quality);

    let mut body = vec![7, 0, 0, 0, 0, 1];
    trial.anchor.encode(&mut body);
    trial.heights.a.encode(&mut body);
    trial.heights.j.encode(&mut body);
    trial.heights.s.encode(&mut body);
    draw_input.block_id.encode(&mut body);
    seed.encode(&mut body);
    view.view().hash().encode(&mut body);
    draw_id.encode(&mut body);
    delay.encode(&mut body);
    merkle_root(&[registered.commit]).encode(&mut body);
    VarU64(1).encode(&mut body);
    body.extend(&core);
    VarU64(signed.len() as u64).encode(&mut body);
    body.extend(signed);
    claim.quality.encode(&mut body);
    claim.credit.encode(&mut body);
    claim.gain.encode(&mut body);
    claim.after.encode(&mut body);
    produced.copy_items(&mut body).unwrap();
    let payloads = BTreeMap::from([(
        h(HashContext::EditPayload, &registered.payload),
        registered.payload.clone(),
    )]);
    let input = seal(
        node,
        parent,
        body,
        payloads,
        Some(Scored {
            count: produced.item_count,
            root: produced.root,
            gain: produced.gain,
            model: claim.after,
        }),
    );
    Landing {
        input,
        quality,
        se,
        plan: frozen.plan().encode_to_vec(),
    }
}

/// The checked results two stores must agree on after the same block.
pub(super) fn projection<S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    id: Hash,
) -> Vec<u8> {
    let entry = &node.nodes[&id];
    let state = &entry.state;
    let k = state.capacity.exponents();
    let mut out = state.ledger.state().encode_to_vec();
    state.release.block_id.encode(&mut out);
    state.release.point.height.encode(&mut out);
    state.release.point.model.encode(&mut out);
    state.ledger.improvements().encode(&mut out);
    state.chainwork.encode(&mut out);
    state.score_work.encode(&mut out);
    for exponent in [k.score, k.data, k.positions, k.registration] {
        exponent.encode(&mut out);
    }
    let clock = state.upgrades.outcome();
    let (first, last) = clock.recorded().unwrap_or_default();
    first.encode(&mut out);
    last.encode(&mut out);
    if let Some(difficulty) = clock.difficulty() {
        out.extend(difficulty.plan().encode_to_vec());
    }
    if let Some(panel) = &entry.panel {
        panel.root().encode(&mut out);
        panel.work.encode(&mut out);
        for model in &panel.models {
            model.model_hash().encode(&mut out);
        }
    }
    out
}

/// Replace the claimed quality of the only Accepted entry and reframe the
/// body commitments, keeping the derived header otherwise.
pub(super) fn misclaimed<S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    parent: Hash,
    input: &BlockInput,
) -> BlockInput {
    let order = &node.cursors[&parent];
    let envelope =
        HeaderEnvelope::decode_bounded(&input.header, &order.active().parameters).unwrap();
    let mut header = envelope.fields().clone();
    let mut claim = header.gain.to_le_bytes().to_vec();
    claim.extend(header.model);
    let end = input
        .body
        .windows(claim.len())
        .position(|bytes| bytes == claim)
        .expect("claimed gain and model");
    let quality = end - 16;
    let mut bad = input.clone();
    let value = i64::from_le_bytes(bad.body[quality..quality + 8].try_into().unwrap());
    bad.body[quality..quality + 8].copy_from_slice(&(value + 1).to_le_bytes());
    let mut package = bad.body.clone();
    package.extend(bad.payloads.values().flatten());
    header.body_id = h(HashContext::BlockBody, &bad.body);
    header.part_root = merkle_root_iter(package.chunks(1 << 20));
    bad.header = mine_active(order, header);
    bad
}
