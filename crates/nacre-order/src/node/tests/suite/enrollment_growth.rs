use super::super::{Temp, tiny_genesis};
use crate::node::policy1::{
    limits,
    trial::{Anchor, FrozenTrial},
};
use crate::node::{
    BlockInput, Failure, Rules, body,
    regular::{self, Window},
};
use crate::parameters::profile::HistoricalDefinitions;
use nacre_codec::{Decode, Encode, HashContext, Reader, h};
use nacre_crypto::{Net, SigningPurpose};
use nacre_edit::{
    AdmissionLocks, Change, Declaration, Error, LayerRef, Mode, Prefix, TrialContext,
};
use nacre_ledger::{
    AccountSigningContext, AuthRule, AuthorityContent, BlockContext, BlockKind, Proof, Signer,
};
use nacre_model::Profile;
use nacre_rules::{
    GenesisBundle, GenesisDocuments, ParameterTable, PoolCommitments,
    admission::{CommitmentCore, EnrollmentContext, LiveRegistrations, stamp_passes},
    capacity::{Exponents, ParentDelivery, SLOT_BYTES, ScoreEnvelope, forward_reserve},
    outcome::{Family, Plan, Price, Registry, Schedule},
    trials::{RevealCore, TrainingVersion},
};
use nacre_store::{Manifest, ShapeMap};
use std::{collections::BTreeMap, sync::Arc};

fn score(score: u64) -> Exponents {
    Exponents {
        score,
        ..Exponents::default()
    }
}

fn registry() -> Registry {
    Registry::new(
        Registry::launch()
            .families()
            .iter()
            .map(|&family| Family {
                enabled: true,
                ..family
            })
            .collect(),
    )
    .unwrap()
}

fn plan(registry: &Registry, scale: u32) -> Plan {
    Plan::new(registry, scale, vec![0; registry.families().len()]).unwrap()
}

fn schedule(scale: u32) -> Schedule {
    let registry = registry();
    plan(&registry, scale).schedule(&registry).unwrap()
}

fn delivery(manifest: &Manifest) -> ParentDelivery {
    ParentDelivery {
        panel: manifest.config().worst_panel_work().unwrap(),
        service: manifest.config().service_work().unwrap(),
        coefficients: manifest.stats().parameters,
        test: 0,
        job: 0,
    }
}

#[test]
fn slots_on_anchor_cut_and_restored_parent() {
    let rules = Rules::new(&ParameterTable::default()).unwrap();
    let manifest = Manifest::genesis(Profile::Nacre).unwrap();
    let delivery = delivery(&manifest);
    let schedule = schedule(2);
    let frozen = score(3);
    let price = |live: Exponents, frozen: Exponents| {
        limits::envelope(
            &rules,
            &schedule,
            manifest.config(),
            delivery.service,
            live,
            live.landing(frozen),
            0,
        )
        .unwrap()
    };
    let anchor = price(frozen, frozen);
    assert_eq!(anchor.slots, 1);
    assert_eq!(price(score(0), frozen).slots, 0);
    assert_eq!(price(score(1), frozen).slots, 1);
    assert_eq!(price(score(4), frozen).slots, anchor.slots);
    // A cut can reduce a landing to zero, and restoration can revive an
    // enrolled start but cannot supply rights it lacked on its own anchor.
    assert_eq!(price(score(4), score(0)).slots, 0);
    assert!(anchor.landing < price(score(4), frozen).live);

    let cap = rules.order.capacity();
    let live = Exponents {
        registration: 0,
        score: 1,
        ..Exponents::default()
    };
    let old_r = 3;
    let both = cap.wire_limits(live, [old_r, live.registration]);
    let current_only = cap.wire_limits(live, [live.registration]);
    assert_eq!(both.body - current_only.body, 8 * cap.registration_bytes);
    assert_eq!(both.block - current_only.block, 8 * cap.registration_bytes);
    assert_eq!(both.payload, current_only.payload);
}

#[test]
fn enrollment_uses_the_active_start_frozen_on_its_anchor() {
    const POOL: &[u8] = include_bytes!("../../../../../nacre-rules/tests/fixtures/pool.nbe");
    const SUITES: &[u8] = include_bytes!("../../../../../nacre-rules/tests/fixtures/suites.nbe");
    let temp = Temp::new();
    let node = temp.current_node();
    let parent = node.tip();
    let model = node.model().unwrap();
    let manifest = model.manifest();
    let anchor = *model.release();
    let registry = registry();
    let plan = plan(&registry, 2);
    let documents = GenesisDocuments::pinned().unwrap();
    let layout = ParameterTable::private_tiny();
    let prepared = GenesisBundle::build(
        anchor.network,
        1_800_000_000_000,
        Profile::NacreTiny,
        &documents,
        &layout,
        PoolCommitments::from_raw(POOL, SUITES).unwrap(),
    )
    .unwrap();
    let mut raw = POOL.to_vec();
    raw[..5].copy_from_slice(&[3, 0, 0, 1, 0]);
    raw.extend(registry.encode_extension().unwrap());
    let pool = PoolCommitments::from_policy1_raw(&raw, SUITES, &registry).unwrap();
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
    let mut successor = prepared.rules.clone();
    successor.predecessor = prepared.rules.hash();
    successor.parameters = table.hash();
    successor.pool = pool.pool();
    let order = crate::OrderParameters::from_verified_rules(HistoricalDefinitions {
        installed: successor.hash(),
        rules: &successor,
        formats: documents.formats(),
        prepared_pin: documents.formats().hash(),
        table: &table,
        pool,
    })
    .unwrap();
    let terms =
        nacre_ledger::SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
    let mut rules = Rules::project(&layout, Some(terms)).unwrap();
    rules.order = order;
    rules.table = table;
    let write = tiny_genesis::model_edit(manifest, 0, 0.25, false)
        .declaration(0, &rules.limits)
        .unwrap();
    // The value encoder rejects a declaration with no destinations.
    // Its minimal v2 frame is still admitted to the signed registration list.
    let empty = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for (frozen_score, is_eligible) in [(0, false), (1, true), (2, true)] {
        let capacity = score(frozen_score);
        let frozen = FrozenTrial::open(
            &Anchor {
                net: (anchor.network.id(), anchor.fork),
                id: anchor.block_id,
                height: 0,
                last_reset: 0,
                last_transition: 0,
                rules: successor.hash(),
                order: &rules.order,
                table: &rules.table,
                pool: pool.pool(),
                registry: &registry,
                plan: &plan,
                capacity,
            },
            false,
        )
        .unwrap()
        .unwrap();
        let net = Net::new(anchor.network.id(), anchor.fork).unwrap();
        let start = *frozen.start();
        let attempt = nacre_ledger::TrainingAttempt {
            net,
            anchor: anchor.block_id,
            start: start.context.start,
            trial: start.context.trial,
        };
        let starts = BTreeMap::from([(1, start)]);
        let version = TrainingVersion::Active;
        let key = tiny_genesis::mining_key();
        let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
        let author = h(HashContext::Account, &rule.encode_to_vec());
        let purpose = SigningPurpose::CommitSign;
        let template_header = include_bytes!(
            "../../../../../../sidecar/test/fixtures/transport-framing-skipped.header"
        );
        let mut header = crate::BlockHeader::decode_exact(template_header).unwrap();
        header.rules = successor.hash();
        header.pool = pool.pool();
        let edit_limits = rules.scaled_limits(capacity);
        let wire = write.encode(&edit_limits).unwrap();
        for (declaration_wire, uses, enrolled) in [
            (wire.as_slice(), write.uses.len(), is_eligible),
            (empty.as_slice(), 0, false),
        ] {
            let mut journal = parent
                .ledger
                .begin_height(
                    &rules.terms,
                    BlockContext {
                        net,
                        genesis: anchor.block_id,
                        parent: anchor.block_id,
                        pool: pool.pool(),
                        kind: BlockKind::Ordinary(attempt),
                    },
                )
                .unwrap();
            let opening_ledger = journal.ledger().root();
            let (fee, bits) = frozen
                .registration()
                .terms(start.context, uses as u128, false)
                .unwrap();
            let mut core = CommitmentCore {
                context: start.context,
                rules: successor.hash(),
                pool: pool.pool(),
                author,
                payer: author,
                hidden: [4; 32],
                bounty: None,
                expected: None,
                declaration: declaration_wire,
                fee,
                stamp: 0,
            };
            let core_wire = loop {
                let wire = core.wire_for(version);
                if stamp_passes(&wire, bits) {
                    break wire;
                }
                core.stamp += 1;
            };
            let signing = AccountSigningContext::from_training_core(
                net,
                purpose,
                purpose.signer_role(),
                author,
                &core_wire,
                version,
            )
            .unwrap();
            let authority = AuthorityContent {
                signer: Signer::Master,
                initial: Some(rule.clone()),
                proof: Proof::new(vec![key.sign(signing.message()).unwrap()]).unwrap(),
            };
            let authority = authority
                .to_content(rules.terms.authority_policy().caps)
                .unwrap();
            let mut raw = core_wire.clone();
            nacre_codec::VarU64(authority.len() as u64).encode(&mut raw);
            raw.extend(&authority);
            raw.push(0);
            let registration = body::Registration {
                raw: &raw,
                core: &core_wire,
                parsed: core,
                declaration: Declaration::decode_registration_from(
                    &mut Reader::new(declaration_wire),
                    &edit_limits,
                )
                .unwrap(),
                authority: &authority,
                sponsor: None,
                pledge: None,
            };
            let window = Window::start_outcome(
                Arc::clone(&frozen),
                anchor,
                journal.effective_parent(),
                edit_limits,
                vec![],
                BTreeMap::new(),
            )
            .unwrap();
            let mut windows = BTreeMap::from([(1, Arc::new(window))]);
            let (live, registered) = Window::enroll(
                &node.env,
                &rules,
                &header,
                &mut windows,
                EnrollmentContext {
                    height: 1,
                    last_transition: 0,
                    starts: &starts,
                },
                &[registration],
                &LiveRegistrations::default(),
                &mut journal,
            )
            .unwrap();
            assert_eq!(live.occupies(&author), enrolled);
            assert_eq!(registered.len(), usize::from(enrolled));
            assert_eq!(windows[&1].registrations(), usize::from(enrolled));
            assert_eq!(journal.ledger().root(), opening_ledger);
        }
    }
}

#[test]
fn byte_slots_are_inclusive_and_floor_uses_the_small_panel() {
    let rules = Rules::new(&ParameterTable::default()).unwrap();
    let config = Manifest::genesis(Profile::Nacre).unwrap();
    let delivery = delivery(&config);
    let schedule = schedule(1);
    let reserve = Price::new(config.config(), 0, 0, rules.order.capacity().score_unit, 0)
        .unwrap()
        .panel(&schedule)
        .unwrap();
    let exact = SLOT_BYTES - reserve.comparison_bytes;
    // This vector can use the general slot rule even when the chosen byte
    // allowance lies outside the table's permitted RevealBytes range.
    for (bytes, slots) in [(exact - 1, 1), (exact, 1), (exact + 1, 0)] {
        assert_eq!(
            nacre_rules::capacity::slot_limit(
                rules.order.capacity().score_unit,
                0,
                reserve.work,
                Some(reserve.comparison_bytes + bytes),
            ),
            Ok(slots)
        );
    }
    // At 1024 delay checkpoints the frame takes 32991 bytes outside the slot.
    let overhead = 184 + 32_772 + 32 + 1 + 2;
    assert_eq!(
        limits::comparison_overhead(&rules, schedule.rows()),
        6 + overhead,
    );
    let exact = SLOT_BYTES + overhead;
    for (bytes, fits) in [
        (0, false),
        (exact - 1, true),
        (exact, true),
        (exact + 1, false),
    ] {
        assert_eq!(
            limits::one_unit_comparison_fits(&rules, schedule.rows(), bytes as usize),
            fits,
        );
    }
    let one = limits::envelope(
        &rules,
        &schedule,
        config.config(),
        delivery.service,
        score(0),
        score(0),
        0,
    )
    .unwrap();
    assert_eq!(one.landing, rules.order.capacity().score_unit);
    assert!(
        forward_reserve(reserve.work, delivery.service, delivery.service).unwrap() > one.landing
    );
}

#[test]
fn checks_every_growing_intermediate_and_exact_forward_reserve() {
    let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
    let manifest = Manifest::genesis(Profile::NacreTiny).unwrap();
    let schedule = schedule(1);
    let service = delivery(&manifest).service;
    let context = trial_context(&manifest);
    let declaration = Declaration {
        rebase: true,
        layout_version: 0,
        changes: vec![
            Change::Widen {
                layer: LayerRef::Main(0),
                new_intermediate: 64,
            },
            Change::Widen {
                layer: LayerRef::Main(0),
                new_intermediate: 80,
            },
        ],
        uses: tiny_genesis::model_edit(&manifest, 0, 0.25, true)
            .declaration(0, &rules.limits)
            .unwrap()
            .uses,
    };
    let effective = score(3);
    let observed = std::cell::RefCell::new(Vec::new());
    let check = |config: &nacre_store::Config| {
        let price = Price::new(
            config,
            0,
            rules.order.value(6, "RevealBytes"),
            rules.order.capacity().score_unit,
            effective.score,
        )
        .unwrap();
        let worst = price.panel(&schedule).unwrap().work;
        let expected = 2 * worst + (1 << 30) + service.max(config.service_work().unwrap());
        observed
            .borrow_mut()
            .push(config.layout_stats().unwrap().parameters);
        for ceiling in [expected - 1, expected, expected + 1] {
            let envelope = ScoreEnvelope {
                live: ceiling,
                landing: ceiling,
                slots: 1,
                standalone: 0,
            };
            let checked =
                limits::check_growth(&rules, &schedule, config, effective, envelope, service);
            if ceiling < expected {
                assert!(matches!(
                    checked,
                    Err(Error::Limit("scheduled forward score capacity"))
                ));
            } else {
                assert_eq!(checked.unwrap(), expected);
            }
        }
        Ok(())
    };
    declaration
        .check_manifest_with_growth(&manifest, context, &rules.limits, Some(&check))
        .unwrap();
    let checked = observed.into_inner();
    assert_eq!(checked.len(), 2);
    assert!(manifest.stats().parameters < checked[0] && checked[0] < checked[1]);
}

fn trial_context(manifest: &Manifest) -> TrialContext {
    let anchor = nacre_store::Release::new(
        u32::from_le_bytes(*b"NT1\0"),
        0,
        [2; 32],
        nacre_store::Point {
            height: 0,
            model: manifest.model_hash(),
        },
    )
    .unwrap();
    TrialContext {
        anchor,
        rules: [3; 32],
        start: 1,
        trial: 0,
        first_inclusion: 2,
        last_inclusion: 2,
    }
}

#[test]
fn post_decay_shortest_field_and_minimum_text() {
    let manifest = Manifest::genesis(Profile::Nacre).unwrap();
    let shape = ShapeMap::new(manifest.config().clone()).unwrap();
    assert_eq!(limits::shortest_field(&shape).unwrap(), 12);
    assert_eq!(limits::shortest_field(&manifest).unwrap(), 12);
    let delivery = delivery(&manifest);
    assert!(
        ParameterTable::default()
            .with_values(&[(4, "TextBytes", 3)])
            .is_err()
    );
    for text in [3, 4, 5] {
        let mut rules = Rules::new(&ParameterTable::default()).unwrap();
        rules.limits.text_bytes = text;
        assert_eq!(
            limits::check_recovery(&rules, delivery.panel, delivery.service, 12).is_ok(),
            text >= 4
        );
    }
    let rules = Rules::new(&ParameterTable::default()).unwrap();
    let half = rules.order.capacity().chunk_limits(score(0)).bytes / 2;
    for field in [half - 1, half, half + 1, u128::MAX] {
        assert_eq!(
            limits::check_recovery(&rules, delivery.panel, delivery.service, field).is_ok(),
            field <= half
        );
    }
}

#[test]
fn framed_skip_leaves_no_registration_or_burn() {
    let bytes = include_bytes!("../../../../../../sidecar/test/fixtures/skipped-registration.body");
    let header =
        include_bytes!("../../../../../../sidecar/test/fixtures/transport-framing-skipped.header");
    let header = crate::BlockHeader::decode_exact(header).unwrap();
    let temp = Temp::new();
    let mut node = temp.current_node();
    let parent = node.tip().ledger.state().clone();
    assert_eq!(node.tip().release.block_id, header.parent);
    let id = node
        .stage(BlockInput {
            header: header.encode_to_vec(),
            body: bytes.to_vec(),
            payloads: Default::default(),
        })
        .unwrap();
    let state = &node.nodes[&id].state;
    assert!(state.registered.is_empty());
    assert_eq!(
        state.ledger.state().supply,
        parent.supply + node.tip().rules.terms.mining.block_pay,
    );
    assert_eq!(node.tip().release.block_id, header.parent);
}

#[test]
fn stale_conflict_and_bad_listed_geometry_leave_no_staged_manifest() {
    let temp = Temp::new();
    let node = temp.current_node();
    let model = node.model().unwrap();
    let anchor = *model.release();
    let mut parent = anchor;
    parent.point.height = 1;
    parent.block_id = [9; 32];
    let rules = &node.tip().rules;
    let context = TrialContext {
        anchor,
        rules: rules.terms.hash(),
        ..trial_context(model.manifest())
    };
    let edit_limits = rules.scaled_limits(score(0));
    let first = tiny_genesis::model_edit(model.manifest(), 0, 0.25, false);
    let mut second = tiny_genesis::model_edit(model.manifest(), 1, 0.5, false);
    let checked = |payload: &nacre_edit::EditPayload| {
        payload
            .declaration(0, &edit_limits)
            .unwrap()
            .check(&model, context, &edit_limits)
            .unwrap()
    };
    let declared = checked(&first);
    let second_declaration = checked(&second);
    assert!(!declared.conflicts(&second_declaration));
    assert!(declared.conflicts(&declared));
    let mut locks = AdmissionLocks::new(context, edit_limits).unwrap();
    let admitted = locks.admit(declared.clone()).unwrap().unwrap();
    let mut prefix = Prefix::new(
        &model,
        context,
        2,
        edit_limits,
        model.manifest().stats().parameters,
    )
    .unwrap();
    let candidate = prefix.apply(&admitted, &first).unwrap();
    let after_first = candidate.manifest().model_hash();
    prefix.advance_for_evidence(candidate).unwrap();
    assert!(matches!(
        prefix.apply(&admitted, &first),
        Err(Error::Stale(_))
    ));
    assert_eq!(prefix.manifest().model_hash(), after_first);
    assert!(
        declared
            .declaration()
            .uses
            .iter()
            .all(|u| u.mode == Mode::Write)
    );

    let mut input = BlockInput {
        header: vec![],
        body: vec![],
        payloads: Default::default(),
    };
    let mut listed = Vec::new();
    let training = nacre_rules::trials::TrainingContext {
        net: (parent.network.id(), parent.fork),
        anchor: anchor.block_id,
        start: 1,
        trial: 0,
    };
    // Mark the second after ID as false while binding the actual detached bytes.
    second.recipe.seed = [9; 32];
    for (payload, after) in [(first, after_first), (second, [0xff; 32])] {
        let raw = payload.encode(&edit_limits).unwrap();
        let id = h(HashContext::EditPayload, &raw);
        listed.push(body::Accepted {
            core: &[],
            opening: RevealCore {
                context: training,
                commit: [0; 32],
                author: [0; 32],
                draw: [0; 32],
                salt: [0; 32],
                payload: id,
                length: raw.len() as u64,
                signals: 0,
            },
            authority: &[],
            quality: 0,
            credit: 0,
            gain: 0,
            after,
        });
        input.payloads.insert(id, raw);
    }
    let store = &node.env.store;
    assert!(store.read_manifest(after_first).is_err());
    let recover = |edits| {
        regular::recover_prefix_geometry(store, (parent, anchor), rules, score(0), edits, &input)
    };
    assert!(matches!(recover(&listed), Err(Failure::Pending)));
    assert!(store.read_manifest(after_first).is_err());
    recover(&listed[..1]).unwrap();
    assert_eq!(
        store.read_manifest(after_first).unwrap().model_hash(),
        after_first
    );
}
