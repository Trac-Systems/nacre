//! Public adjudication. ItemDispute 3 bytes are bounded before any target
//! lookup and bound to an installed target's retained rows before scoring.
//! Public evidence, a saved verdict on restart and a private sample's fault
//! reach the same two-job verifier. The node deduplicates only after
//! authentication, caches and journals each verdict, relays proven faults
//! and never consults a filing, fee or balance.
//!
//! The landing below is a real policy-1 block on the tiny fixture models,
//! installed as a retained entry. Replay refuses a landing
//! whose rows disagree with its models, so faulty rows are fed to the
//! retained panel's verifier directly, and the mismatch fixture points the
//! retained child endpoint at the parent model (fault injection only).

use super::super::*;
use crate::{
    BlockVersion, CheckedBody, HeaderEnvelope,
    node::{
        policy1::{
            causal::CausalReplay,
            close::{Measurement, OutcomeClock},
            row::{ItemRow, ItemRows, ItemWriter, RowLayout},
            stats,
            verdict::{self, Evidence, Reason},
        },
        replay::{TemplateFields, preview_template},
    },
};
use nacre_codec::{ListProof, VarU64, merkle_root_iter};
use nacre_exam::{Catalog, Policy1};
use nacre_ledger::{
    AcceptedAward, AccountSigningContext, AuthorityContent, AuthorityPolicy, HeightJournal,
    ScoreTemplate, Signer, score_signing_message,
};
use nacre_rules::{
    GenesisDocuments, PoolCommitments,
    admission::{CommitmentCore, stamp_passes},
    grants::ScoreRows,
    outcome::{Difficulty, Family, Plan, Registry, Schedule},
    trials::{RevealCore, TrainingVersion, hiding_preimage_for},
};
use nacre_text::Tokenizer;
use serde_json::Value;

const ACTIVE: BlockVersion = BlockVersion::Active;
const TRAINING: TrainingVersion = TrainingVersion::Active;
const PRODUCER: Hash = [27; 32];
const RECIPIENT: Hash = [28; 32];
const TRANSFER: u128 = 200_000;
const STORED: u64 = nacre_exam::DRAW_ROWS as u64;
const PREFIX: usize = 34;
const F: u64 = 1 << 32;
const PEER: Hash = [0x51; 32];

// Helpers for building a retained landing fixture.
fn memory() -> capacity::MemoryAllowance {
    capacity::MemoryAllowance::new(Some(u128::MAX))
}

type FixtureNode = Coordinator<tiny_genesis::CatalogFixture, Fixture>;

fn active_fixture(
    node: &FixtureNode,
    registry: &Registry,
) -> (
    Arc<Rules>,
    crate::ActiveRules,
    Catalog<Fixture>,
    Measurement,
) {
    use crate::parameters::profile::HistoricalDefinitions;

    let prior = ParameterTable::private_tiny();
    let table = ParameterTable::active()
        .with_values(&[
            (6, "InitialWork", 8),
            (6, "WorkMin", 1),
            (6, "Segments", 4),
            (6, "Steps", 32),
            (6, "StampBits", 8),
            (6, "FreeBits", 1),
        ])
        .unwrap();
    let mut definition = tiny_genesis::genesis(&prior).rules;
    let data = tiny_genesis::objects();
    let old_pool = data.get("Pool", &definition.pool).unwrap().wire();
    let suites = data.get("Suites", &definition.guards).unwrap().wire();
    let mut pool = [&[3, 0, 0, 1, 0], &old_pool[5..]].concat();
    pool.extend(registry.encode_extension().unwrap());
    let pins = PoolCommitments::from_policy1_raw(&pool, suites, registry).unwrap();
    definition.predecessor = definition.hash();
    definition.parameters = table.hash();
    definition.pool = pins.pool();

    let docs = GenesisDocuments::pinned().unwrap();
    let formats = docs.formats();
    let order = crate::OrderParameters::from_verified_rules(HistoricalDefinitions {
        installed: definition.hash(),
        rules: &definition,
        formats,
        prepared_pin: formats.hash(),
        table: &table,
        pool: pins,
    })
    .unwrap();
    let terms = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
    let mut rules = Rules::project(&prior, Some(terms)).unwrap();
    rules.order = order.clone();
    rules.table = table;
    let active = crate::ActiveRules {
        fork: 0,
        rules: definition.hash(),
        parameters: order,
        pool: definition.pool,
        guards: definition.guards,
    };
    let measurement =
        Measurement::new(&rules.table, Some(&(definition, formats.clone())), registry).unwrap();
    let tip = node.tip();
    let catalog = tip.exams.active();
    let catalog = catalog
        .rebind_policy1(
            nacre_exam::CatalogPins {
                pool: active.pool,
                ..catalog.pins()
            },
            &pool,
            suites,
            Policy1::new(Arc::new(registry.clone()), Arc::default()),
        )
        .unwrap();
    (Arc::new(rules), active, catalog, measurement)
}

fn mine(mut header: BlockHeader, order: &BlockHistory) -> Vec<u8> {
    let key = order.next_work_key().unwrap();
    loop {
        match header.verify_work_for(ACTIVE, &key) {
            Ok(()) => return HeaderEnvelope::new(ACTIVE, header).encode_to_vec(),
            Err(Error::InvalidValue("block puzzle")) => header.nonce += 1,
            Err(error) => panic!("test work: {error}"),
        }
    }
}

#[allow(clippy::too_many_arguments, reason = "exact fixture fields")]
fn wire(
    order: &BlockHistory,
    active: &crate::ActiveRules,
    journal: &HeightJournal<'_>,
    close: HeightClose<'_>,
    items: Option<(u64, Hash)>,
    body: &[u8],
    payload: &[u8],
    funding: Option<(Hash, ScoreRows, AuthorityPolicy)>,
) -> Vec<u8> {
    let package = [body, payload].concat();
    let template = preview_template(
        order,
        journal,
        close,
        TemplateFields {
            active,
            time_ms: order.median_at(order.height()).unwrap() + 1,
            parameters: active.parameters.hash(),
            items,
            improving: items.is_some(),
            parent_improvements: 0,
            body,
            package_bytes: package.len() as u64,
            part_root: merkle_root_iter(package.chunks(1 << 20)),
            bond: funding.map_or(0, |_| journal.score_bond(close.producer).unwrap()),
            grant: funding.map(|(grant, ..)| grant),
        },
    )
    .unwrap();
    let mut raw = template.encode_to_vec();
    funding.is_some().encode(&mut raw);
    if let Some((grant, rows, policy)) = funding {
        let message =
            score_signing_message(net(), &template.encode_to_vec(), &grant, policy, rows).unwrap();
        raw.extend(grant);
        raw.extend(
            tiny_genesis::mining_key()
                .sign(&message)
                .unwrap()
                .to_nbe()
                .unwrap(),
        );
    }
    raw.extend([0; 16]);
    let header = HeaderEnvelope::decode_bounded(&raw, &active.parameters)
        .unwrap()
        .fields()
        .clone();
    mine(header, order)
}

fn context(order: &BlockHistory, active: &crate::ActiveRules, kind: BlockKind) -> BlockContext {
    BlockContext {
        net: net(),
        genesis: order.genesis_id(),
        parent: order.tip_id(),
        pool: active.pool,
        kind,
    }
}

fn ordinary_journal<'a>(parent: &'a Snapshot<Fixture>, order: &BlockHistory) -> HeightJournal<'a> {
    let trial = attempt(net(), order.opening().unwrap().0);
    parent
        .ledger
        .begin_staggered_height_with_upgrades(
            &parent.rules.terms,
            context(order, order.active(), BlockKind::Ordinary(trial)),
            Some(trial),
            None,
            parent.upgrades.retiring(),
        )
        .unwrap()
}

fn run(
    node: &FixtureNode,
    order: &BlockHistory,
    parent: &Snapshot<Fixture>,
    input: &BlockInput,
) -> Result<replay::Candidate<Fixture>> {
    node.env.replay(
        &node.service_branch(order),
        parent,
        input,
        &mut tiny_genesis::CatalogFixture,
        &node.inputs,
        None,
        memory(),
    )
}

fn bootstrap(
    node: &FixtureNode,
    plan: Plan,
    registry: &Registry,
) -> (BlockHistory, Snapshot<Fixture>) {
    let mut parent = (*node.tip()).clone();
    let mut order = node.prefix(parent.release.block_id).unwrap();
    let (rules, active, catalog, measurement) = active_fixture(node, registry);
    let journal = parent
        .ledger
        .begin_height(
            &rules.terms,
            context(&order, &active, BlockKind::Activation { migration: false }),
        )
        .unwrap();
    let mut book = parent.upgrades.clone();
    book.set_test_outcome(OutcomeClock::test_state(
        measurement,
        Difficulty::new(plan, 1),
        1,
    ));
    let close = HeightClose {
        accepted: &[],
        gain: 0,
        model: parent.release.point.model,
        minimum: parent.ledger.state().minimum,
        upgrade: book.commitment(active.rules).unwrap(),
        producer: PRODUCER,
    };
    // The bridge and genesis rules have their own integration tests.
    // Seed this checked test branch at the first switched height.
    let raw = wire(
        &order,
        &active,
        &journal,
        close,
        None,
        &[7, 0, 0, 0, 0, 0, 0],
        &[],
        None,
    );
    let header = HeaderEnvelope::decode_bounded(&raw, &active.parameters).unwrap();
    let template = ScoreTemplate::decode_exact(&raw[..crate::HEADER_PREFIX_BYTES]).unwrap();
    let settled = journal
        .close_with_rows(close, &template, None, header.fields().nonce, 1544)
        .unwrap()
        .settled;
    let staged = order.stage_envelope(header, Some(active), None).unwrap();
    let checked = order.check_body(&staged, CheckedBody::Transition).unwrap();
    let release = Release::new(
        order.network(),
        0,
        checked.id(),
        Point {
            height: 1,
            model: close.model,
        },
    )
    .unwrap();
    let mut ledger = settled.ledger().clone();
    let mut account = Account::with_balance(100_000_000);
    account.auth = Some(AuthRule::Single(Box::new(key().public_key().unwrap())));
    ledger
        .insert(
            LedgerKey::Account(SENDER),
            LedgerLeaf::Account(Box::new(account)),
        )
        .unwrap();
    let mut opening = settled.state().clone();
    opening.supply = ledger.outstanding().unwrap();
    opening.ledger = ledger.root();
    parent.ledger = SettledLedger::from_state(1, 0, opening, ledger).unwrap();
    parent.release = release;
    parent.services.insert(0, parent.services[0]);
    let service = service::Point::new(
        nacre_model::Profile::NacreTiny,
        crate::node::capacity::maxima::Source {
            height: parent.release.point.height,
            model: parent.release.point.model,
            value: parent.services[0],
        },
        parent.parent_delivery.price(),
        parent.budget.live_budget,
        &rules,
        &parent.ledger,
    )
    .unwrap();
    parent.service_history.insert(0, Arc::new(service));
    parent.rules = rules;
    parent.exams = ExamHistory::new(catalog);
    parent.upgrades = book;
    let _undo = parent
        .capacity
        .check_height(parent.parent_delivery, 1, Delivery::default())
        .unwrap();
    order.push_checked(checked).unwrap();
    (order, parent)
}

fn train_auth(core: &[u8], purpose: SigningPurpose) -> AuthorityContent {
    let signer = AccountSigningContext::from_training_core(
        net(),
        purpose,
        purpose.signer_role(),
        SENDER,
        core,
        TRAINING,
    )
    .unwrap();
    AuthorityContent {
        signer: Signer::Master,
        initial: None,
        proof: Proof::new(vec![key().sign(signer.message()).unwrap()]).unwrap(),
    }
}

fn transaction(terms: SettlementParameters, height: u64, nonce: u64, action: &[u8]) -> Vec<u8> {
    let mut core = vec![2, 0];
    net().network_id().encode(&mut core);
    net().fork_id().encode(&mut core);
    SENDER.encode(&mut core);
    0u16.encode(&mut core);
    nonce.encode(&mut core);
    core.extend([0, 0]);
    2u128.encode(&mut core);
    17u128.encode(&mut core);
    1_600_000u64.encode(&mut core);
    height.encode(&mut core);
    core.extend([0, 1]);
    core.extend(action);
    core.push(0);
    let purpose = SigningPurpose::Tx;
    let signer = AccountSigningContext::from_transaction_core(
        net(),
        purpose,
        purpose.signer_role(),
        SENDER,
        &core,
        terms.authority_policy(),
    )
    .unwrap();
    let mut signed = vec![2, 0];
    signed.extend(core);
    Proof::new(vec![key().sign(signer.message()).unwrap()])
        .unwrap()
        .encode(&mut signed);
    signed.push(0);
    signed
}

fn execute(journal: &mut HeightJournal<'_>, parent: &Snapshot<Fixture>, raw: &[u8], grant: bool) {
    let tx = SignedTx::read(&mut Reader::new(raw), parent.rules.terms.authority_policy()).unwrap();
    journal
        .include_transaction(&tx.request(net(), parent.ledger.state().base_rate))
        .unwrap();
    if grant {
        journal.execute_mining_grant().unwrap();
    } else {
        journal.execute_actions().unwrap();
    }
    assert_eq!(
        journal.receipts()[0].outcome,
        Outcome::Success,
        "grant setup: {grant}"
    );
}

fn ordinary_active(
    node: &FixtureNode,
    order: &mut BlockHistory,
    parent: &Snapshot<Fixture>,
    registration: Option<&[u8]>,
    setup_grant: bool,
) -> Snapshot<Fixture> {
    let mut body = vec![7, 0, registration.is_some().into()];
    if let Some(raw) = registration {
        body.extend_from_slice(raw);
    }
    let mut journal = ordinary_journal(parent, order);
    body.push(setup_grant.into());
    if setup_grant {
        let tx = transaction(
            parent.rules.terms,
            journal.height(),
            0,
            &tiny_genesis::mining_grant_action(60_000_000),
        );
        execute(&mut journal, parent, &tx, true);
        body.extend(tx);
    }
    body.extend([0, 0, 0]);
    let close = HeightClose {
        accepted: &[],
        gain: 0,
        model: parent.release.point.model,
        minimum: parent.ledger.state().minimum,
        upgrade: parent.upgrades.commitment(order.active().rules).unwrap(),
        producer: PRODUCER,
    };
    let input = BlockInput {
        header: wire(
            order,
            order.active(),
            &journal,
            close,
            None,
            &body,
            &[],
            None,
        ),
        body,
        payloads: BTreeMap::new(),
    };
    let checked = run(node, order, parent, &input).unwrap();
    assert!(checked.panel.is_none());
    assert_eq!(checked.block.header().gain, 0);
    assert_eq!(checked.block.header().last_target, order.last_target());
    assert_eq!(checked.state.ledger.improvements(), 0);
    assert_eq!(
        checked.state.ledger.state().minimum,
        parent.ledger.state().minimum
    );
    assert_eq!(
        checked.state.release.point.model,
        parent.release.point.model
    );
    assert!(
        checked.state.windows[&checked.state.ledger.height()]
            .outcome()
            .is_some()
    );
    order.push_checked(checked.block).unwrap();
    checked.state
}

/// A funded policy-1 landing with only family 0 enabled at scale 1: 1544
/// stored rows and 16 generated rows, all produced by the actual models.
struct Landed {
    candidate: replay::Candidate<Fixture>,
    schedule: Schedule,
    ordinals: Vec<u32>,
    models: Vec<nacre_store::Manifest>,
}

#[allow(clippy::too_many_lines, reason = "build a single landed history")]
fn landing(node: &FixtureNode) -> Landed {
    let registry = Registry::new(
        Registry::launch()
            .families()
            .iter()
            .map(|&family| Family {
                enabled: family.id == 0,
                ..family
            })
            .collect(),
    )
    .unwrap();
    let plan = Plan::new(&registry, 1, vec![0; registry.families().len()]).unwrap();
    let (mut order, mut parent) = bootstrap(node, plan, &registry);

    let (trial, start) = order.opening().unwrap();
    let manifest = node
        .env
        .store
        .read_manifest(parent.release.point.model)
        .unwrap();
    let limits = Window::opening_limits(&parent.rules, start, &parent).unwrap();
    let payload = tiny_genesis::model_edit(&manifest, 0, 1.0, false);
    let declaration = payload
        .declaration(parent.release.point.height, &limits)
        .unwrap();
    let raw = payload.encode(&limits).unwrap();
    let payload = h(HashContext::EditPayload, &raw);
    let salt = [45; 32];
    let (fee, stamp_bits) = parent
        .rules
        .registrations
        .terms(start.context, declaration.uses.len() as u128, false)
        .unwrap();
    let declaration = declaration.encode(&limits).unwrap();
    let mut commit = CommitmentCore {
        context: start.context,
        rules: order.active().rules,
        pool: order.active().pool,
        author: SENDER,
        payer: SENDER,
        hidden: h(
            HashContext::CommitHide,
            &hiding_preimage_for(start.context, SENDER, salt, payload, TRAINING),
        ),
        bounty: None,
        expected: None,
        declaration: &declaration,
        fee,
        stamp: 0,
    };
    let mut signed = loop {
        let core = commit.wire_for(TRAINING);
        if stamp_passes(&core, stamp_bits) {
            break core;
        }
        commit.stamp += 1;
    };
    let terms = parent.rules.terms;
    signed.extend(
        train_auth(&signed, SigningPurpose::CommitSign)
            .to_nbe(terms.authority_policy().caps)
            .unwrap(),
    );
    signed.push(0);
    let commit = h(HashContext::Commit, &signed);
    parent = ordinary_active(node, &mut order, &parent, Some(&signed), true);
    while order.height() < trial.heights.b - 1 {
        parent = ordinary_active(node, &mut order, &parent, None, false);
    }

    let window = &parent.windows[&trial.heights.a];
    let frozen = window.outcome().unwrap();
    let history = &parent.trial_exams[&trial.heights.a];
    let view = history.view(exam_trial(trial)).unwrap();
    let input = order.draw_input().unwrap();
    let (delay, seed) = crate::DelayProof::generate(&input, &parent.rules.order).unwrap();
    let draw = view.draw_with_plan(seed.hash(), frozen.plan()).unwrap();
    let schedule = frozen.schedule();
    let (_, envelope) = window
        .landing_limits(
            &parent,
            &manifest,
            0,
            replay::score_envelope(&parent, Exponents::default(), Exponents::default(), 0).unwrap(),
        )
        .unwrap();
    let (models, _) = window
        .preview(
            &node.env,
            &parent,
            commit,
            &raw,
            (Exponents::default(), envelope),
        )
        .unwrap();
    let model_ids = [models[0].model_hash(), models[1].model_hash()];
    let ends = models
        .iter()
        .map(|m| scoring::Endpoint::load(&node.env.store, m).unwrap())
        .collect::<Vec<_>>();
    let jobs = items::load_jobs(&draw, view, &mut tiny_genesis::CatalogFixture).unwrap();
    let ordinals = draw
        .items()
        .iter()
        .map(|item| item.ordinal)
        .collect::<Vec<_>>();
    let layout = RowLayout::new(ACTIVE, Some(schedule), &ordinals).unwrap();
    let shape = crate::ComparisonShape::regular(ACTIVE, Some(schedule), 1).unwrap();
    let mut writer = ItemWriter::new(Vec::new(), shape, Some(layout)).unwrap();
    let tokenizer = node.env.tokenizer.as_deref();
    for (pos, job) in jobs.iter().enumerate() {
        let kind = draw.items()[pos].row.kind;
        let [(before, left), (after, right)] =
            [0, 1].map(|i| job.run_with_history(&ends[i], kind, tokenizer).unwrap());
        writer
            .push(
                [
                    (before.value, before.checks.as_slice()),
                    (after.value, after.checks.as_slice()),
                ],
                [&left, &right],
            )
            .unwrap();
    }
    let causal = CausalReplay::new(schedule, seed.hash(), tokenizer, memory());
    for position in STORED..schedule.rows() {
        let job = schedule.job(seed.hash(), position).unwrap();
        let [before, after] =
            [0, 1].map(|i| causal.generate(position, job.ordinal, &ends[i]).unwrap());
        writer
            .push(
                [(before.value, &[]), (after.value, &[])],
                [&before.ids, &after.ids],
            )
            .unwrap();
    }
    let items = writer.finish().unwrap();
    let draw_id = draw.hash();
    let mut result_ids = Vec::new();
    let rows = ItemRows::new(&items, shape.item_count(), shape, Some(layout)).unwrap();
    let mut measured = stats::Accumulator::new(Some(schedule), 1);
    for row in rows {
        let row = row.unwrap();
        let checks = row.scores.map(|score| score.checks().collect::<Vec<_>>());
        measured
            .push_row(
                row.comparison,
                row.position,
                row.kind,
                row.ordinal,
                [
                    (row.scores[0].value, &checks[0]),
                    (row.scores[1].value, &checks[1]),
                ],
            )
            .unwrap();
        result_ids.push(h(
            HashContext::ExamResult,
            &[&[3, 0][..], &draw_id, &model_ids[0], &model_ids[1], row.raw].concat(),
        ));
    }
    let measured = measured
        .finish(
            crate::outcome_settlement::ComparisonBinding {
                draw: draw_id,
                before: model_ids[0],
                after: model_ids[1],
            },
            &parent.rules.order,
            |_| {},
        )
        .unwrap();
    let gain = u64::try_from(measured.quality).unwrap();
    assert!(measured.guards_pass && u128::from(gain) >= measured.threshold);
    assert!(gain >= order.demand().unwrap());

    let opening = RevealCore {
        context: start.context,
        commit,
        author: SENDER,
        draw: draw_id,
        salt,
        payload,
        length: raw.len() as u64,
        signals: 0,
    };
    let reveal = opening.wire_for(TRAINING);
    let auth = train_auth(&reveal, SigningPurpose::RevealSign);
    let mut journal = parent
        .ledger
        .begin_staggered_height_with_upgrades(
            &terms,
            context(
                &order,
                order.active(),
                BlockKind::Improvement {
                    attempt: window.attempt,
                    start_root: window.snapshot.root(),
                },
            ),
            Some(attempt(net(), order.opening().unwrap().0)),
            None,
            parent.upgrades.retiring(),
        )
        .unwrap();
    journal
        .verify_enrolled_opening(
            &window.signed_registration(commit).unwrap().1,
            &reveal,
            &auth,
        )
        .unwrap();
    let mut transfer = vec![0];
    RECIPIENT.encode(&mut transfer);
    [0u8; 32].encode(&mut transfer);
    TRANSFER.encode(&mut transfer);
    let tx = transaction(terms, journal.height(), 1, &transfer);
    execute(&mut journal, &parent, &tx, false);

    let mut body = vec![7, 0, 0, 1];
    body.extend(tx);
    body.extend([0, 1]);
    trial.anchor.encode(&mut body);
    trial.heights.a.encode(&mut body);
    trial.heights.j.encode(&mut body);
    input.s.encode(&mut body);
    input.block_id.encode(&mut body);
    seed.hash().encode(&mut body);
    view.view().hash().encode(&mut body);
    draw_id.encode(&mut body);
    delay.encode(&mut body);
    merkle_root_iter([commit]).encode(&mut body);
    body.push(1);
    body.extend(&reveal);
    body.extend(auth.to_nbe(terms.authority_policy().caps).unwrap());
    measured.quality.encode(&mut body);
    0u64.encode(&mut body);
    gain.encode(&mut body);
    model_ids[1].encode(&mut body);
    body.extend(items);
    let award = AcceptedAward {
        commit,
        author: SENDER,
        gain,
        bounty: None,
    };
    let mut book = parent.upgrades.clone();
    let closing = book
        .finish(journal.height(), [(0, gain)], journal.ledger())
        .unwrap();
    journal.defer_proposal_closing(closing);
    let close = HeightClose {
        accepted: &[award],
        gain,
        model: model_ids[1],
        minimum: parent.ledger.state().minimum,
        upgrade: book.commitment(order.active().rules).unwrap(),
        producer: SENDER,
    };
    let grant = parent
        .ledger
        .ledger()
        .mining_grant(SENDER)
        .unwrap()
        .unwrap()
        .id;
    let funding = Some((
        grant,
        ScoreRows::regular(shape.item_count(), 1),
        terms.authority_policy(),
    ));
    let root = merkle_root_iter(result_ids.iter().copied());
    let input = BlockInput {
        header: wire(
            &order,
            order.active(),
            &journal,
            close,
            Some((shape.item_count(), root)),
            &body,
            &raw,
            funding,
        ),
        body,
        payloads: BTreeMap::from([(payload, raw)]),
    };
    let candidate = run(node, &order, &parent, &input).unwrap();
    assert!(candidate.block.header().bond > 0);
    Landed {
        candidate,
        schedule: schedule.clone(),
        ordinals,
        models: models.to_vec(),
    }
}

/// Retain the checked landing as a staged entry, as replay leaves it after
/// its full active check. It is not selected, so no Head moves.
fn install(node: &mut FixtureNode, candidate: replay::Candidate<Fixture>) -> Hash {
    let id = candidate.block.id();
    node.nodes.insert(
        id,
        Entry {
            block: Some(candidate.block),
            filing_inputs: candidate.filing_inputs,
            proposal_count: candidate.proposal_count,
            state: Arc::new(candidate.state),
            panel: candidate.panel,
            children: vec![],
            #[cfg(windows)]
            detached: Default::default(),
            #[cfg(windows)]
            detached_ancestor: None,
        },
    );
    id
}

fn kind_at(position: u64) -> u8 {
    let mut end = 0;
    nacre_exam::QUOTAS
        .iter()
        .position(|&quota| {
            end += u64::from(quota);
            position < end
        })
        .map_or(25, |kind| kind as u8)
}

fn first_of(kind: u8) -> u64 {
    (0..STORED)
        .find(|&position| kind_at(position) == kind)
        .unwrap()
}

fn replace(raw: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut changed = raw.to_vec();
    changed[at..at + bytes.len()].copy_from_slice(bytes);
    changed
}

/// Byte offset of a field slice within its row.
fn offset(row: &ItemRow<'_>, field: &[u8]) -> usize {
    field.as_ptr() as usize - row.raw.as_ptr() as usize
}

/// One canonical stored or generated ItemResult with its path at `index`,
/// for bound checks that never reach a target.
fn evidence_wire(
    target: Hash,
    (comparison, position, kind): (u64, u64, u8),
    checks: &[u64],
    histories: [&[u32]; 2],
    (index, count): (u64, u64),
) -> Vec<u8> {
    let mut wire = vec![3, 0];
    target.encode(&mut wire);
    comparison.encode(&mut wire);
    position.encode(&mut wire);
    kind.encode(&mut wire);
    0u32.encode(&mut wire);
    for _ in 0..2 {
        0u64.encode(&mut wire);
        VarU64(checks.len() as u64).encode(&mut wire);
        for check in checks {
            check.encode(&mut wire);
        }
    }
    for history in histories {
        if !history.is_empty() {
            VarU64(history.len() as u64).encode(&mut wire);
            for id in history {
                id.encode(&mut wire);
            }
        }
    }
    let path = (0..=64)
        .find_map(|depth| ListProof::new(index, count, vec![[9; 32]; depth]).ok())
        .unwrap();
    path.encode(&mut wire);
    wire
}

fn forks() -> Value {
    serde_json::from_str(include_str!(
        "../../../../../../reference/traces-node/forks/forks.json"
    ))
    .unwrap()
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

#[test]
fn coordinates_fit_at_each_limit() {
    let fits = verdict::fits_for_test;
    // Migration comparison 0: exactly 1544 rows and index = position.
    for (count, expected) in [(1543, false), (1544, true), (1545, false)] {
        assert_eq!(fits(0, 0, 0, count), expected, "migration count {count}");
    }
    assert!(fits(0, 1543, 1543, 1544));
    assert!(!fits(0, 5, 6, 1544));
    // First regular comparison: index = position, at least 1544 rows.
    for (count, expected) in [(1543, false), (1544, true), (2104, true)] {
        assert_eq!(fits(1, 0, 0, count), expected, "first count {count}");
    }
    assert!(fits(1, 2103, 2103, 2104));
    assert!(!fits(1, 5, 6, 2104));
    // Later comparisons imply R from (index − position) / (comparison − 1).
    for (index, count, expected) in [
        (1543, 3086, false),
        (1544, 3088, true),
        (1545, 3090, true),
        (2104, 4207, false),
        (2104, 4208, true),
        (2104, 2105, false),
    ] {
        assert_eq!(
            fits(2, 0, index, count),
            expected,
            "index {index} count {count}"
        );
    }
    // position < R on both sides of the boundary.
    assert!(fits(2, 1543, 3087, 3088));
    assert!(!fits(2, 1544, 3088, 4632));
    // Uneven offsets, index below position, comparisons beyond the count and
    // extreme widths never fit.
    assert!(fits(3, 0, 4208, 6312));
    assert!(!fits(3, 1, 4208, 6312));
    assert!(!fits(3, 0, 4208, 4208 + 2104 - 1));
    assert!(!fits(2, 5, 4, 10_000));
    assert!(!fits(u64::MAX, 0, u64::MAX - 1, u64::MAX));
    assert!(!fits(2, 0, u64::MAX - 1, u64::MAX));
    assert!(fits(2, 0, 1 << 62, 1 << 63));
}

#[test]
fn item_dispute_3_bounds_precede_target_lookup() {
    let data = forks();
    let rows = data["context"]["rows"].as_u64().unwrap();
    let target = |name: &str| -> Hash { hex(&data["blocks"][name]["id"]).try_into().unwrap() };
    let saved = [
        (&data["collection"]["equal"]["proof"], "honest", 0),
        (&data["collection"]["unequal"]["proof"], "first-value", 0),
        (&data["later_public_proof"]["proof"], "thinking", rows - 1),
        (
            &data["later_public_proof"]["honest"]["proof"],
            "honest",
            rows - 1,
        ),
        (
            &data["collection"]["thinking"]["proof"],
            "thinking",
            rows - 1,
        ),
    ];
    for (proof, name, index) in saved {
        let wire = hex(proof);
        assert_eq!(
            Evidence::read(&wire).unwrap(),
            Some(Evidence {
                target: target(name),
                comparison: 1,
                position: index,
                index,
                count: rows,
            }),
            "{name} {index}"
        );
    }
    let honest = hex(&data["collection"]["equal"]["proof"]);
    let thinking = hex(&data["later_public_proof"]["proof"]);

    // Other versions keep the historical route, which refuses them itself.
    for version in [2u16, 4] {
        assert_eq!(
            Evidence::read(&replace(&honest, 0, &version.to_le_bytes())).unwrap(),
            None
        );
    }
    // The 131168-byte envelope is inclusive.
    let limit = 131_168;
    for (length, expect_length_error) in [(limit - 1, false), (limit, false), (limit + 1, true)] {
        let mut padded = thinking.clone();
        padded.resize(length, 0);
        let error = Evidence::read(&padded).unwrap_err();
        assert_eq!(
            matches!(error, Failure::Invalid("proof length")),
            expect_length_error,
            "{length}: {error:?}"
        );
    }
    let kind_at_byte = PREFIX + 16;
    let position = |raw: &[u8], at: u64| replace(raw, PREFIX + 8, &at.to_le_bytes());
    let malformed = [
        // The stored kind is fixed by the position, 1543 is the last stored row.
        (replace(&honest, kind_at_byte, &[25]), "kind"),
        (position(&honest, 1543), "kind"),
        (position(&honest, 1544), "kind"),
        (position(&thinking, 1543), "kind"),
        // Coordinates against the path index and count.
        (replace(&thinking, PREFIX, &2u64.to_le_bytes()), "position"),
        (replace(&thinking, PREFIX, &0u64.to_le_bytes()), "position"),
        (position(&thinking, 2102), "position"),
        ([&thinking[..], &[0]].concat(), "encoding"),
        (thinking[..thinking.len() - 1].to_vec(), "encoding"),
    ];
    for (wire, stage) in &malformed {
        let error = Evidence::read(wire).unwrap_err();
        let matched = match *stage {
            "kind" => matches!(error, Failure::Invalid("item dispute kind")),
            "position" => matches!(error, Failure::Invalid("item dispute position")),
            _ => matches!(error, Failure::Encoding(_)),
        };
        assert!(matched, "{stage}: {error:?}");
    }

    // History counts and IDs at both ends of their ranges.
    let at = (1, 1544, 25);
    let place = (1544, 1560);
    let generated_ids = 128 * 126;
    let long = vec![7u32; generated_ids];
    let longer = vec![7u32; generated_ids + 1];
    let guard = vec![7u32; 64];
    let guard_over = vec![7u32; 65];
    let highest = [nacre_text::VOCAB_SIZE - 1];
    let outside = [nacre_text::VOCAB_SIZE];
    let last_guard = (1, STORED - 1, 24);
    let last_place = (STORED - 1, 1544);
    let first_guard = (1, first_of(17), 17);
    let guard_place = (first_of(17), 1544);
    for (wire, ok) in [
        (evidence_wire([1; 32], at, &[], [&[1], &long], place), true),
        (
            evidence_wire([1; 32], at, &[], [&[1], &longer], place),
            false,
        ),
        (
            evidence_wire([1; 32], at, &[], [&[1], &highest], place),
            true,
        ),
        (
            evidence_wire([1; 32], at, &[], [&[1], &outside], place),
            false,
        ),
        (
            evidence_wire([1; 32], first_guard, &[], [&[1], &guard], guard_place),
            true,
        ),
        (
            evidence_wire([1; 32], first_guard, &[], [&[1], &guard_over], guard_place),
            false,
        ),
        (
            evidence_wire([1; 32], last_guard, &[], [&[1], &guard], last_place),
            true,
        ),
        (
            evidence_wire([1; 32], last_guard, &[], [&[], &[]], last_place),
            false,
        ),
        (
            evidence_wire(
                [1; 32],
                (1, first_of(9), 9),
                &[F],
                [&[], &[]],
                (first_of(9), 1544),
            ),
            true,
        ),
        (
            evidence_wire(
                [1; 32],
                (1, first_of(9), 9),
                &[F + 1],
                [&[], &[]],
                (first_of(9), 1544),
            ),
            false,
        ),
    ] {
        assert_eq!(
            Evidence::read(&wire).is_ok(),
            ok,
            "{:?}",
            Evidence::read(&wire)
        );
    }
    let mut empty_history = evidence_wire([1; 32], at, &[], [&[1], &[1]], place);
    let child_count = PREFIX + 8 + 8 + 1 + 4 + 9 + 9 + 1 + 4;
    assert_eq!(empty_history[child_count], 1);
    empty_history[child_count] = 0;
    empty_history.splice(child_count + 1..child_count + 5, []);
    assert!(matches!(
        Evidence::read(&empty_history),
        Err(Failure::Invalid("item history count"))
    ));

    // Through a node: a well-formed complaint about an unknown target waits,
    // a malformed or other-version one is refused, and none scores, charges,
    // records or journals anything.
    let dir = Temp::new();
    let mut node = tiny_genesis::node(&dir, &ParameterTable::private_tiny());
    let journal = node.archive.last_record().unwrap();
    for (wire, pending) in [
        (honest.clone(), true),
        (thinking.clone(), true),
        (malformed[0].0.clone(), false),
        (replace(&honest, 0, &4u16.to_le_bytes()), false),
    ] {
        let result = node.dispute(PEER, &wire);
        assert_eq!(
            matches!(result, Err(Failure::Pending)),
            pending,
            "{result:?}"
        );
        assert!(result.is_err());
    }
    for name in ["honest", "thinking"] {
        assert_eq!(
            node.meters.usage(PEER, target(name)).unwrap(),
            DisputeUsage::default()
        );
        assert!((0..rows as usize).all(|index| node.verdict(target(name), index).is_none()));
    }
    assert_eq!(node.archive.last_record().unwrap(), journal);
    assert_eq!(node.evidence().count(), 0);
}

#[allow(clippy::too_many_lines, reason = "one landed block for every route")]
#[test]
fn public_evidence_and_sampled_faults_share_the_two_job_verifier() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    // Fixed ample capacity keeps the verdicts independent of other load on
    // the host. Shortage is injected explicitly below.
    let ample = fixed_capacity(1 << 60);
    let mut node: FixtureNode = Coordinator::fixture_with_access(
        &dir.0,
        &tiny_genesis::genesis(&table).genesis,
        &table,
        tiny_genesis::CatalogFixture,
        vec![],
        ArchiveAccess::Measured(Check::Sample, Arc::clone(&ample)),
    )
    .unwrap();
    let tokenizer = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tokenizer = Arc::new(Tokenizer::load(&tokenizer).unwrap());
    node.env.tokenizer = Some(Arc::clone(&tokenizer));
    let Landed {
        candidate,
        schedule,
        ordinals,
        models,
    } = landing(&node);
    let rows = schedule.rows();
    assert_eq!(rows, STORED + 16);
    let header = candidate.block.header().clone();
    let published = node.tip().ledger.state().clone();
    let target_state = candidate.state.ledger.state().clone();
    let id = install(&mut node, candidate);
    assert_eq!(id, header.id_for(ACTIVE));
    let layout = RowLayout::new(ACTIVE, Some(&schedule), &ordinals).unwrap();
    let proof = |node: &FixtureNode, index: u64| {
        node.nodes[&id]
            .panel
            .as_ref()
            .unwrap()
            .proof(id, index as usize)
            .unwrap()
    };
    let usage = |node: &FixtureNode| node.meters.usage(PEER, id).unwrap();
    let journal = |node: &FixtureNode| node.archive.last_record().unwrap();
    let work =
        |node: &FixtureNode, index: u64| node.dispute_panel(id).pair_work(index as usize).unwrap();

    // Row indices: a loss row whose endpoints differ, one and two checks, a
    // guard history and the first and last generated rows.
    let differs = (0..STORED)
        .find(|&index| {
            let wire = proof(&node, index);
            let row = layout
                .read_row(&mut Reader::new(&wire[PREFIX..]), 1, index)
                .unwrap();
            row.kind == 0 && row.scores[0] != row.scores[1]
        })
        .unwrap();
    let [check, checks, guard] = [9, 16, 17].map(first_of);
    let [generated, last] = [STORED, rows - 1];

    // Equality on both layouts rejects only that complaint, is charged in
    // full, journaled, cached and deduplicated after authentication.
    for index in [check, checks, guard, generated, last] {
        let wire = proof(&node, index);
        let evidence = Evidence::read(&wire).unwrap().unwrap();
        assert_eq!(
            (evidence.target, evidence.index, evidence.count),
            (id, index, rows)
        );
        let (before, recorded) = (usage(&node), journal(&node));
        assert!(!node.dispute(PEER, &wire).unwrap(), "{index}");
        let charged = usage(&node);
        assert_eq!(charged.peer - before.peer, work(&node, index));
        assert_eq!(charged.target - before.target, work(&node, index));
        assert_eq!(journal(&node), recorded + 1);
        let verdict = node.verdict(id, index as usize).unwrap();
        assert!(!verdict.upheld && !verdict.local);
        assert_eq!(Reason::of(verdict.upheld).as_str(), "item-correct");
        assert_eq!(verdict.proof, wire);
        assert!(!node.dispute(PEER, &wire).unwrap());
        assert_eq!(usage(&node), charged);
        assert_eq!(journal(&node), recorded + 1);
    }
    assert!(!node.excluded(id));
    assert_eq!(node.evidence().count(), 0);

    // The verifier itself, on the actual models: each listed fault in an
    // otherwise exact row proves a mismatch, the exact row does not, and a
    // missing tokenizer proves nothing.
    {
        let panel = node.nodes[&id].panel.as_ref().unwrap();
        let active = panel.active.as_ref().unwrap();
        let ends = panel.endpoints(0, &node.env.store, false).unwrap();
        let verify = |raw: &[u8], index: u64, tokenizer: Option<&Tokenizer>| {
            let row = layout.read_exact_row(raw, 1, index).unwrap();
            active.compare(&row, panel.jobs(), ends.each_ref(), 0, tokenizer, memory())
        };
        let exact = |index: u64| {
            let wire = proof(&node, index);
            let row = layout
                .read_row(&mut Reader::new(&wire[PREFIX..]), 1, index)
                .unwrap();
            let raw = row.raw.to_vec();
            (raw, wire)
        };
        let mut faults = Vec::new();
        // Loss value on the child, then on the baseline only.
        let (raw, wire) = exact(differs);
        let row = layout.read_exact_row(&raw, 1, differs).unwrap();
        for side in [1, 0] {
            let at = offset(&row, row.scores[side].raw);
            let value = row.scores[side].value + 1;
            faults.push((
                replace(&raw, at, &value.to_le_bytes()),
                differs,
                "loss value",
            ));
        }
        assert_eq!(evidence_index(&wire), differs);
        // One wrong check of kind 9, and the second check of kind 16.
        let (raw, _) = exact(check);
        let row = layout.read_exact_row(&raw, 1, check).unwrap();
        let first = row.scores[1].checks().next().unwrap();
        let wrong = if first == F { F - 1 } else { first + 1 };
        let at = offset(&row, row.scores[1].raw) + 9;
        faults.push((replace(&raw, at, &wrong.to_le_bytes()), check, "check"));
        let (raw, _) = exact(checks);
        let row = layout.read_exact_row(&raw, 1, checks).unwrap();
        let second = row.scores[1].checks().nth(1).unwrap();
        let at = offset(&row, row.scores[1].raw) + 17;
        faults.push((
            replace(&raw, at, &(F - second).to_le_bytes()),
            checks,
            "check",
        ));
        // A changed guard reply ID and a changed thinking ID of a generated
        // row, each leaving the verdict as committed.
        for index in [guard, last] {
            let (raw, _) = exact(index);
            let row = layout.read_exact_row(&raw, 1, index).unwrap();
            let history = row.histories[1];
            let (slot, id) = history
                .tokens()
                .enumerate()
                .find(|&(_, id)| id < nacre_text::BASE_VOCAB_SIZE)
                .unwrap();
            let at =
                offset(&row, history.raw) + history.raw.len() - 4 * (history.tokens().len() - slot);
            let other = if id == 0 { 1 } else { 0 };
            faults.push((
                replace(&raw, at, &u32::to_le_bytes(other)),
                index,
                "history",
            ));
        }
        for index in [differs, check, checks, guard, generated, last] {
            let (raw, _) = exact(index);
            assert!(!verify(&raw, index, Some(&tokenizer)).unwrap(), "{index}");
        }
        for (raw, index, fault) in &faults {
            assert!(
                verify(raw, *index, Some(&tokenizer)).unwrap(),
                "{fault} at {index}"
            );
        }
        // Generated jobs need the pinned tokenizer for the family checker.
        for index in [generated, last] {
            let (raw, _) = exact(index);
            assert!(
                matches!(verify(&raw, index, None), Err(Failure::Pending)),
                "{index}"
            );
        }
        // The full private check finds nothing, and a private claim the
        // public verifier does not reproduce is never recorded.
        let params = &node.nodes[&id].state.rules.order;
        let all = items::CheckPlan::All;
        assert!(
            panel
                .private_check(&header, &node.env, params, &all, 0, memory())
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            verdict::confirm_sampled(panel, &header, &proof(&node, differs), &node.env, memory()),
            Err(Failure::Pending)
        ));
    }

    // A missing backend proves nothing: no verdict and no journal record.
    // The identical bytes are scored once it returns.
    let wire = proof(&node, generated + 1);
    node.env.tokenizer = None;
    let recorded = journal(&node);
    assert!(matches!(node.dispute(PEER, &wire), Err(Failure::Pending)));
    assert!(node.verdict(id, generated as usize + 1).is_none());
    assert_eq!(journal(&node), recorded);
    node.env.tokenizer = Some(Arc::clone(&tokenizer));
    assert!(!node.dispute(PEER, &wire).unwrap());
    assert_eq!(journal(&node), recorded + 1);
    // Unknown local memory waits before any charge or scoring.
    let wire = proof(&node, generated + 2);
    node.env.capacity_source = Arc::new(CapacityFixture {
        disk: Some(1 << 60),
        memory: None,
    });
    let (charged, recorded) = (usage(&node), journal(&node));
    let result = node.dispute(PEER, &wire);
    assert!(
        matches!(result, Err(Failure::CapacityPending(_))),
        "{result:?}"
    );
    assert!(node.verdict(id, generated as usize + 2).is_none());
    assert_eq!((usage(&node), journal(&node)), (charged, recorded));
    node.env.capacity_source = Arc::clone(&ample);
    assert!(!node.dispute(PEER, &wire).unwrap());
    assert_eq!(journal(&node), recorded + 1);

    // A saved verdict is recomputed by the same verifier on restart. A
    // record claiming more than the verifier reproduces waits.
    let honest_verdict = node.verdict(id, check as usize).unwrap().clone();
    let mut forged = honest_verdict.clone();
    forged.upheld = true;
    node.verdicts.remove(&(id, check as usize));
    assert!(matches!(restore(&mut node, forged), Err(Failure::Pending)));
    assert!(node.verdict(id, check as usize).is_none() && !node.excluded(id));
    restore(&mut node, honest_verdict).unwrap();
    assert!(!node.verdict(id, check as usize).unwrap().upheld);

    // Fault injection: the retained child endpoint now runs the parent
    // model, so the committed child rows disagree with it.
    node.nodes
        .get_mut(&id)
        .unwrap()
        .panel
        .as_mut()
        .unwrap()
        .models[1] = models[0].clone();
    let sampled = {
        let panel = node.nodes[&id].panel.as_ref().unwrap();
        let params = &node.nodes[&id].state.rules.order;
        let sampled = panel
            .private_check(
                &header,
                &node.env,
                params,
                &items::CheckPlan::All,
                0,
                memory(),
            )
            .unwrap()
            .expect("sampled fault");
        let index = evidence_index(&sampled);
        assert_eq!(sampled, proof(&node, index));
        assert_eq!(
            verdict::confirm_sampled(panel, &header, &sampled, &node.env, memory()).unwrap(),
            index as usize
        );
        sampled
    };
    let index = evidence_index(&sampled) as usize;
    assert!(node.verdict(id, index).is_none());

    // Bad copies first: a changed sibling, a changed claimed value with
    // the original path, a truncated path and an unknown target. None of
    // them is charged, cached or journaled, so the good copy still counts.
    let path_at = sampled.len() - 32;
    let row = layout
        .read_row(&mut Reader::new(&sampled[PREFIX..]), 1, index as u64)
        .unwrap();
    let value_at = PREFIX + offset(&row, row.scores[1].raw);
    let value = row.scores[1].value ^ 1;
    let (charged, recorded) = (usage(&node), journal(&node));
    for (bad, pending) in [
        (replace(&sampled, path_at, &[!sampled[path_at]]), false),
        (replace(&sampled, value_at, &value.to_le_bytes()), false),
        (sampled[..sampled.len() - 1].to_vec(), false),
        (replace(&sampled, 2, &[!sampled[2]]), true),
    ] {
        let result = node.dispute(PEER, &bad);
        assert_eq!(
            matches!(result, Err(Failure::Pending)),
            pending,
            "{result:?}"
        );
        assert!(result.is_err());
        assert!(node.verdict(id, index).is_none());
        assert_eq!((usage(&node), journal(&node)), (charged, recorded));
    }
    assert!(node.dispute(PEER, &sampled).unwrap());
    let upheld = node.verdict(id, index).unwrap().clone();
    assert!(upheld.upheld && !upheld.local);
    assert_eq!(Reason::of(upheld.upheld).as_str(), "item-mismatch");
    assert!(node.excluded(id));
    assert_eq!(usage(&node).peer - charged.peer, work(&node, index as u64));
    assert_eq!(journal(&node), recorded + 1);
    // Relay: the proven fault is offered as exact public evidence, the
    // exact rows are not.
    assert_eq!(node.evidence().collect::<Vec<_>>(), [sampled.as_slice()]);
    assert!(node.dispute(PEER, &sampled).unwrap());
    assert_eq!(journal(&node), recorded + 1);
    // Equality verdicts on other rows stand.
    assert!(!node.verdict(id, check as usize).unwrap().upheld);

    // The journal keeps the complete proof: tag, upheld, local, blob, seal.
    let number = journal(&node);
    let path = dir.0.join("chain").join(format!("{number:020}.nbe"));
    let record = std::fs::read(path).unwrap();
    let mut reader = Reader::new(&record[3..record.len() - 32]);
    assert_eq!(record[..3], [2, 1, 0]);
    let length = VarU64::decode(&mut reader).unwrap().0 as usize;
    assert_eq!(reader.take(length).unwrap(), sampled.as_slice());
    assert_eq!(reader.remaining(), 0);

    // Restart: the saved mismatch is recomputed, restores the exclusion and
    // is relayed again. A record denying the fault waits instead.
    node.verdicts.remove(&(id, index));
    node.excluded.remove(&id);
    let mut denied = upheld.clone();
    denied.upheld = false;
    assert!(matches!(restore(&mut node, denied), Err(Failure::Pending)));
    assert!(!node.excluded(id) && node.verdict(id, index).is_none());
    restore(&mut node, upheld).unwrap();
    assert!(node.excluded(id));
    assert_eq!(node.evidence().collect::<Vec<_>>(), [sampled.as_slice()]);

    // No payment: the reporter has no account, and neither the published
    // state nor the target's settled state changed.
    assert_eq!(node.tip().ledger.state(), &published);
    let target = &node.nodes[&id].state.ledger;
    assert_eq!(target.state(), &target_state);
    assert!(target.ledger().account(PEER).unwrap().is_none());
}

fn evidence_index(wire: &[u8]) -> u64 {
    Evidence::read(wire).unwrap().unwrap().index
}

/// The fork repair folded the old `restore` wrapper into `restore_recorded`.
fn restore<S: CatalogSource, D: Clone>(
    node: &mut Coordinator<S, D>,
    verdict: Verdict,
) -> Result<()> {
    node.restore_recorded(verdict, None)
        .map_err(|(ReplayFailure::Record(error) | ReplayFailure::Local(error))| error)
}
