//! The policy-1 training window on isolated tiny active rules.
//!
//! The resolver selects the active column using test pins. The staged
//! fixture catalog is the base of each View. The frozen Pool is pinned to
//! that catalog unless a test checks that a different base is refused. Delay ends use four
//! segments of 32 steps. Draw 2 bytes, the delay chain and band prefix sums
//! are recomputed independently of the code under test.

use std::{
    collections::{BTreeMap, HashSet},
    path::Path,
    sync::{Arc, OnceLock},
};

use nacre_codec::{BoundedBytes, BoundedString, Decode, Network, VarU64, hash_object};
use nacre_exam::{Blob, Catalog, CatalogPins, CatalogSource, Fixture, ObjectKey};
use nacre_ledger::Ledger;
use nacre_model::Profile;
use nacre_rules::{
    Formats, Genesis, GenesisBundle, GenesisDocuments, PoolCommitments, RuleSet,
    admission::registration_root,
    outcome::{Family, FamilyClass, Registry},
    trials::{TrialError, hiding_preimage_for},
};
use nacre_store::{Point, Release};

use super::*;
use crate::{
    TrialHeights as Calendar,
    node::{Rules, regular::Window},
    parameters::profile::HistoricalDefinitions,
};

const POOL: &[u8] = include_bytes!("../../../../../nacre-rules/tests/fixtures/pool.nbe");
const SUITES: &[u8] = include_bytes!("../../../../../nacre-rules/tests/fixtures/suites.nbe");
const NT1: u32 = u32::from_le_bytes(*b"NT1\0");
const NET: (u32, u32) = (NT1, 0);
const SEED: Hash = [0x5e; 32];

fn block(height: u64) -> Hash {
    let mut id = [0xb0; 32];
    id[..8].copy_from_slice(&height.to_le_bytes());
    id
}

fn roster(enabled: impl Fn(u64) -> bool) -> Registry {
    Registry::new(
        Registry::launch()
            .families()
            .iter()
            .map(|&family| Family {
                enabled: enabled(family.id),
                ..family
            })
            .collect(),
    )
    .unwrap()
}

/// Tiny active rules for one roster, resolved with test pins and no approval.
struct Active {
    order: OrderParameters,
    table: ParameterTable,
    rules: Hash,
    pool: PoolCommitments,
}

fn active_rules(registry: &Registry) -> Active {
    static BASE: OnceLock<(RuleSet, Formats)> = OnceLock::new();
    let (prepared, formats) = BASE.get_or_init(|| {
        let documents = GenesisDocuments::pinned().unwrap();
        let bundle = GenesisBundle::build(
            Network::from_id(NT1).unwrap(),
            1_800_000_000_000,
            Profile::NacreTiny,
            &documents,
            &ParameterTable::private_tiny(),
            PoolCommitments::from_raw(POOL, SUITES).unwrap(),
        )
        .unwrap();
        (bundle.rules, documents.formats().clone())
    });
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
    let mut raw = POOL.to_vec();
    raw[..5].copy_from_slice(&[3, 0, 0, 1, 0]);
    raw.extend(registry.encode_extension().unwrap());
    let pool = PoolCommitments::from_policy1_raw(&raw, SUITES, registry).unwrap();
    let mut next = prepared.clone();
    next.predecessor = prepared.hash();
    next.parameters = table.hash();
    next.pool = pool.pool();
    let order = OrderParameters::from_verified_rules(HistoricalDefinitions {
        installed: next.hash(),
        rules: &next,
        formats,
        prepared_pin: formats.hash(),
        table: &table,
        pool,
    })
    .unwrap();
    Active {
        order,
        table,
        rules: next.hash(),
        pool,
    }
}

fn objects() -> &'static nacre_replay::TraceFile {
    static DATA: OnceLock<nacre_replay::TraceFile> = OnceLock::new();
    DATA.get_or_init(|| {
        nacre_replay::fixture_genesis_objects(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
            .unwrap()
    })
}

struct Objects;
impl CatalogSource for Objects {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(objects().get(key.kind.name(), &key.id).map(|record| {
            assert!(record.wire().len() <= max);
            record.wire().to_vec()
        }))
    }
}

fn exams() -> ExamHistory<Fixture> {
    let genesis =
        Genesis::decode_exact(objects().get("Genesis", &objects().tip()).unwrap().wire()).unwrap();
    let catalog = Catalog::stage_fixture(
        CatalogPins {
            pool: genesis.pool,
            suites: genesis.guards,
            tokenizer: genesis.tokenizer,
        },
        genesis.network,
        genesis.zero_model,
        &mut Objects,
    )
    .unwrap();
    ExamHistory::new(catalog)
}

/// One frozen start on the given anchor height, reset and roster.
struct Start<'a> {
    active: &'a Active,
    registry: &'a Registry,
    plan: &'a Plan,
    pool: Hash,
    reset: u64,
    transition: u64,
    capacity: Exponents,
}

impl Start<'_> {
    fn anchor(&self, height: u64) -> Anchor<'_> {
        Anchor {
            net: NET,
            id: block(height),
            height,
            last_reset: self.reset,
            last_transition: self.transition,
            rules: self.active.rules,
            order: &self.active.order,
            table: &self.active.table,
            pool: self.pool,
            registry: self.registry,
            plan: self.plan,
            capacity: self.capacity,
        }
    }

    fn open(&self, height: u64) -> Arc<FrozenTrial> {
        FrozenTrial::open(&self.anchor(height), false)
            .unwrap()
            .unwrap()
    }
}

/// A complete claim for one frozen start, derived without the release code.
struct Claimed {
    proof: DelayProof,
    claim: TrialDraw,
    wire: Vec<u8>,
}

fn delay(frozen: &FrozenTrial, order: &OrderParameters, block_at_s: Hash) -> (DelayProof, Hash) {
    let (network, fork) = frozen.context().net;
    let input = DrawInput {
        network,
        fork,
        s: frozen.heights().draw_input,
        block_id: block_at_s,
    };
    let (proof, seed) = DelayProof::generate(&input, order).unwrap();
    (proof, seed.hash())
}

/// 05 Draw 2 framed by hand from the policy-0 bytes of the same selections:
/// version 2, seed and pool, then the Plan, then the counted 1544 rows.
fn draw2_bytes(stored: &[u8], plan: &Plan) -> Vec<u8> {
    let mut plan_bytes = vec![2, 0];
    plan_bytes.extend(plan.scale().to_le_bytes());
    VarU64(plan.levels().len() as u64).encode(&mut plan_bytes);
    plan_bytes.extend(plan.levels());
    assert_eq!(&stored[..2], &[1, 0]);
    [&[2, 0], &stored[2..66], &plan_bytes[..], &stored[66..]].concat()
}

fn claimed<D>(
    frozen: &FrozenTrial,
    order: &OrderParameters,
    view: &TrialView<D>,
    plan: &Plan,
) -> Claimed {
    let s = frozen.heights().draw_input;
    let (proof, seed) = delay(frozen, order, block(s));
    let stored = view.draw(seed).unwrap().encode_to_vec();
    let wire = draw2_bytes(&stored, plan);
    Claimed {
        proof,
        claim: TrialDraw {
            context: frozen.context(),
            input_height: s,
            input_block: block(s),
            seed,
            view: view.view().hash(),
            draw: h(HashContext::ExamItems, &wire),
        },
        wire,
    }
}

fn buried(frozen: &FrozenTrial) -> Burial {
    Burial {
        checked: frozen.heights().buried,
        block_at_s: Some(block(frozen.heights().draw_input)),
    }
}

fn string<const N: usize>(text: &str) -> BoundedString<N> {
    BoundedString::new(text.to_owned()).unwrap()
}

fn blob(data: Vec<u8>) -> Blob {
    Blob {
        data: BoundedBytes::new(data).unwrap(),
    }
}

/// An ExamOpen Tx core with a synthetic single-byte document of kind 0.
fn opening_tx(base: Hash, nonce: u64, symbol: u8) -> Vec<u8> {
    let len = 167;
    let original = blob(vec![symbol; len]);
    let notices = blob(b"private test only".to_vec());
    let provenance = blob(
        [
            vec![1, 0, 0],
            string::<4091>("offline synthetic").encode_to_vec(),
        ]
        .concat(),
    );
    let source = nacre_exam::Source {
        corpus: string("synthetic"),
        uri: string("urn:fixture"),
        revision: string("1"),
        license: string("CC0-1.0"),
        license_uri: string("urn:fixture"),
        notices: hash_object(HashContext::ExamBlob, &notices),
        provenance: hash_object(HashContext::ExamBlob, &provenance),
        original: hash_object(HashContext::ExamBlob, &original),
        transform: string("verbatim"),
    };
    let mut bytes = vec![1, 0];
    bytes.extend_from_slice(b"NT1\0\0\0\0\0");
    [3u8; 32].encode(&mut bytes);
    0u16.encode(&mut bytes);
    nonce.encode(&mut bytes);
    bytes.extend_from_slice(&[0, 0]); // Master, no initial rule
    1u128.encode(&mut bytes);
    0u128.encode(&mut bytes);
    500000u64.encode(&mut bytes);
    504u64.encode(&mut bytes);
    bytes.extend_from_slice(&[0, 1]); // no sponsor, one action
    let start = bytes.len();
    bytes.push(57);
    [symbol; 32].encode(&mut bytes);
    [0u8; 32].encode(&mut bytes);
    base.encode(&mut bytes);
    bytes.push(0);
    source.encode(&mut bytes);
    original.encode(&mut bytes);
    notices.encode(&mut bytes);
    provenance.encode(&mut bytes);
    VarU64(len as u64).encode(&mut bytes);
    for _ in 0..len {
        u32::from(symbol - 33).encode(&mut bytes);
    }
    (1_000_000 + 1000 * (bytes.len() - start + 16) as u128).encode(&mut bytes);
    bytes.push(0); // empty memo
    bytes
}

/// Archived openings at the given (height, index) positions, by Tx ID.
fn openings<'a>(
    ids: &'a [Hash],
    txs: &'a [Vec<u8>],
    placed: [(u64, u32); 3],
) -> impl FnMut(Hash) -> nacre_exam::Result<Option<Opening<'a>>> + 'a {
    move |id| {
        let i = ids.iter().position(|&x| x == id).unwrap();
        Ok(Some(Opening {
            height: placed[i].0,
            index: placed[i].1,
            tx: &txs[i][..],
            tx_version: 1,
        }))
    }
}

/// The listed improvement at b with the valid delay and View.
fn improvement<'a, D>(
    frozen: &FrozenTrial,
    view: &'a TrialView<D>,
    good: &'a Claimed,
    reveals: &'a [(RevealCore, RevealBinding)],
    root: Hash,
    slots: u64,
) -> Improvement<'a, D> {
    Improvement {
        block_at_s: Some(block(frozen.heights().draw_input)),
        view,
        delay: &good.proof,
        claim: good.claim,
        reveals,
        root,
        slots,
    }
}

fn reveal(context: TrainingContext, commit: Hash, draw: Hash) -> (RevealCore, RevealBinding) {
    let (author, salt, payload) = ([0x51; 32], [0x52; 32], [0x53; 32]);
    let core = RevealCore {
        context,
        commit,
        author,
        draw,
        salt,
        payload,
        length: 76,
        signals: 0,
    };
    let hidden = h(
        HashContext::CommitHide,
        &hiding_preimage_for(context, author, salt, payload, TrainingVersion::Active),
    );
    let binding = RevealBinding {
        context,
        commit,
        author,
        hidden,
        declaration_matches: true,
        actual_payload: payload,
        actual_length: 76,
    };
    (core, binding)
}

fn invalid<T>(result: Result<T>) -> &'static str {
    match result {
        Err(Failure::Invalid(message)) => message,
        Err(other) => panic!("expected an invalid result, got {other:?}"),
        Ok(_) => panic!("expected an invalid result"),
    }
}

fn codec<T>(result: Result<T>) -> nacre_codec::Error {
    match result {
        Err(Failure::Encoding(error)) => error,
        Err(other) => panic!("expected an encoding failure, got {other:?}"),
        Ok(_) => panic!("expected an encoding failure"),
    }
}

#[test]
fn open_freezes_deadlines_profile_plan_and_fee_class() {
    let registry = roster(|_| true);
    let active = active_rules(&registry);
    let plan = Plan::new(&registry, 2, vec![0; 32]).unwrap();
    let start = Start {
        active: &active,
        registry: &registry,
        plan: &plan,
        pool: [0x70; 32],
        reset: 0,
        transition: 0,
        capacity: Exponents::default(),
    };
    let frozen = start.open(743);
    assert_eq!(
        frozen.heights(),
        TrialHeights {
            start: 744,
            close: 745,
            draw_input: 748,
            buried: 750,
            first_use: 751,
            landing: 761,
        }
    );
    assert_eq!(
        frozen.context(),
        TrainingContext {
            net: NET,
            anchor: block(743),
            start: 744,
            trial: 743 / 18,
        }
    );
    // Plan 2 framing for C = 32: 6 + b(32) + 32 = 39, Draw 112780 + 39.
    assert_eq!(Plan::wire_bytes(&registry), 39);
    assert_eq!(plan.encode_to_vec().len(), 39);
    assert_eq!(frozen.draw_bytes(), 112_819);
    assert_eq!(frozen.schedule().rows(), 1544 + 560 * 2);
    assert_eq!(frozen.weight(3).unwrap(), (1, 16 * 32));
    assert!(frozen.binds(active.rules, [0x70; 32]));
    assert!(!frozen.binds(active.rules, active.pool.pool()));
    assert_eq!(frozen.reset(), 0);

    // A scheduled transition at a opens no start.
    assert!(
        FrozenTrial::open(&start.anchor(743), true)
            .unwrap()
            .is_none()
    );

    // b + Maturity must fit u64: last a is 2^64 − 1 − 17 − 100.
    let last = u64::MAX - 117;
    for (a, fits) in [(last - 1, true), (last, true), (last + 1, false)] {
        let result = FrozenTrial::open(&start.anchor(a - 1), false);
        if fits {
            let heights = result.unwrap().unwrap().heights();
            assert_eq!(heights.landing.checked_add(100), Some(a + 117));
        } else {
            assert_eq!(invalid(result), "trial schedule");
        }
    }
    let anchor = start.anchor(u64::MAX);
    assert_eq!(
        invalid(FrozenTrial::open(&anchor, false)),
        "trial start height"
    );

    // Reset order: r(A) ≤ A.height and the last transition ≤ r(A).
    for (reset, transition, valid) in [
        (743, 743, true),
        (744, 0, false),
        (700, 701, false),
        (700, 700, true),
    ] {
        let start = Start {
            reset,
            transition,
            ..start
        };
        let result = FrozenTrial::open(&start.anchor(743), false);
        if valid {
            let frozen = result.unwrap().unwrap();
            assert_eq!(frozen.context().trial, (743 - reset) / 18);
        } else {
            assert_eq!(invalid(result), "trial reset height");
        }
    }

    // Policy 0 parameters never open a policy-1 start.
    let prepared = OrderParameters::private_tiny();
    let tiny = ParameterTable::private_tiny();
    let mut anchor = start.anchor(743);
    anchor.order = &prepared;
    anchor.table = &tiny;
    assert_eq!(
        invalid(FrozenTrial::open(&anchor, false)),
        "policy-1 trial rules"
    );
    let mut anchor = start.anchor(743);
    anchor.table = &tiny;
    assert_eq!(
        invalid(FrozenTrial::open(&anchor, false)),
        "policy-1 trial rules"
    );

    // An all-disabled roster and a Plan of another roster are refused.
    let disabled = roster(|_| false);
    let mut anchor = start.anchor(743);
    anchor.registry = &disabled;
    let idle = Plan::initial(&disabled);
    anchor.plan = &idle;
    assert_eq!(
        invalid(FrozenTrial::open(&anchor, false)),
        "empty outcome registry"
    );
    let mut longer = Registry::launch().families().to_vec();
    longer.push(Family {
        id: 32,
        generator: 1,
        class: FamilyClass::Short,
        enabled: true,
    });
    let longer = Registry::new(longer).unwrap();
    let mut anchor = start.anchor(743);
    anchor.registry = &longer;
    assert!(matches!(
        FrozenTrial::open(&anchor, false),
        Err(Failure::Encoding(nacre_codec::Error::InvalidValue(
            "outcome plan"
        )))
    ));

    // The frozen Draw 2 length follows the roster count across a LEB width
    // change: 112780 + 6 + b(C) + C for C = 127 and 128.
    for (count, bytes) in [(127u64, 112_914), (128, 112_916)] {
        let mut families = roster(|_| true).families().to_vec();
        families.extend((32..count).map(|id| Family {
            id,
            generator: 1,
            class: FamilyClass::Short,
            enabled: id % 2 == 0,
        }));
        let wide = Registry::new(families).unwrap();
        let wide_active = active_rules(&wide);
        let wide_plan = Plan::initial(&wide);
        let frozen = Start {
            active: &wide_active,
            registry: &wide,
            plan: &wide_plan,
            ..start
        }
        .open(743);
        assert_eq!(frozen.draw_bytes(), bytes);
        assert_eq!(
            frozen.draw_bytes(),
            112_780 + wide_plan.encode_to_vec().len()
        );
        // 32 launch entries plus the 48 even IDs 32..=126 are enabled.
        assert_eq!(frozen.weight(32).unwrap(), (1, 16 * 80));
        assert_eq!(frozen.weight(33).unwrap(), (0, 1));
    }

    // Fee class on A: work-only iff a ≤ Maturity or j ≥ FreeTrial.
    let terms = frozen.registration();
    assert_eq!((terms.maturity, terms.free_trial), (100, 3));
    assert_eq!(
        (terms.stamp_bits, terms.structure_bits, terms.free_bits),
        (8, 4, 1)
    );
    for (height, reset, work_only) in [
        (98, 98, true),
        (99, 99, true),
        (100, 100, false),
        (100, 0, true),
        (199, 190, false),
        (199 + 2 * 18, 190, false),
        (199 + 3 * 18, 190, true),
    ] {
        let start = Start {
            reset,
            transition: 0,
            ..start
        };
        let frozen = start.open(height);
        assert_eq!(frozen.work_only(), work_only, "a = {}", height + 1);
        let (fee, bits) = frozen
            .registration()
            .terms(frozen.context(), 2, true)
            .unwrap();
        assert_eq!(fee == 0, work_only);
        assert_eq!(bits, 8 + 4 + u32::from(work_only));
    }
}

#[test]
fn adjacent_starts_across_an_update_keep_their_frozen_terms() {
    let registry = roster(|_| true);
    let active = active_rules(&registry);
    let exams = exams();
    let pool = exams.active().pins().pool;
    // The update at X = 744 raises family 5 and the score multiplier.
    let before = Plan::new(&registry, 2, vec![0; 32]).unwrap();
    let mut raised = vec![0; 32];
    raised[5] = 1;
    let after = Plan::new(&registry, 2, raised).unwrap();
    let old = Start {
        active: &active,
        registry: &registry,
        plan: &before,
        pool,
        reset: 0,
        transition: 0,
        capacity: Exponents {
            score: 4,
            ..Exponents::default()
        },
    };
    let new = Start {
        plan: &after,
        capacity: Exponents {
            score: 5,
            ..Exponents::default()
        },
        ..old
    };
    let first = old.open(743);
    let second = new.open(744);
    assert_eq!((first.heights().start, first.heights().landing), (744, 761));
    assert_eq!(
        (second.heights().start, second.heights().landing),
        (745, 762)
    );

    // Each start is one shared immutable value in the node window.
    let limits = Rules::new(&ParameterTable::private_tiny()).unwrap().limits;
    let window = |frozen: &Arc<FrozenTrial>| {
        let anchor = Release::new(
            NT1,
            0,
            frozen.context().anchor,
            Point {
                height: frozen.heights().start - 1,
                model: [0x33; 32],
            },
        )
        .unwrap();
        Arc::new(
            Window::start_outcome(
                Arc::clone(frozen),
                anchor,
                &Ledger::new(),
                limits,
                Vec::new(),
                BTreeMap::new(),
            )
            .unwrap(),
        )
    };
    let mut windows = BTreeMap::from([(744, window(&first))]);
    let branch = windows.clone();
    windows.insert(745, window(&second));
    let shared = |map: &BTreeMap<u64, Arc<Window>>, start| {
        Arc::clone(map[&start].outcome().expect("policy-1 window"))
    };
    assert!(Arc::ptr_eq(&shared(&windows, 744), &first));
    assert!(Arc::ptr_eq(&shared(&branch, 744), &first));
    assert!(!Arc::ptr_eq(&shared(&windows, 744), &shared(&windows, 745)));
    assert_eq!(shared(&windows, 744).plan(), &before);
    assert_eq!(shared(&windows, 744).capacity().score, 4);
    assert_eq!(shared(&windows, 745).plan(), &after);
    assert_eq!(shared(&windows, 745).capacity().score, 5);
    assert_eq!(windows[&744].exam_trial(), first.exam_trial());
    assert_eq!(windows[&744].attempt.trial, first.context().trial);
    // The shared terms are counted once across branch clones.
    let mut seen = HashSet::new();
    let once = windows[&744].capacity_bytes(&mut seen);
    assert_eq!(
        branch[&744].capacity_bytes(&mut seen) + first.capacity_bytes(),
        once
    );

    // A window cannot be bound to another anchor or network.
    for (network, fork, height, id) in [
        (NT1, 0, 742, block(743)),
        (NT1, 1, 743, block(743)),
        (NT1, 0, 743, block(742)),
    ] {
        let anchor = Release::new(
            network,
            fork,
            id,
            Point {
                height,
                model: [0x33; 32],
            },
        )
        .unwrap();
        assert_eq!(
            invalid(Window::start_outcome(
                Arc::clone(&first),
                anchor,
                &Ledger::new(),
                limits,
                Vec::new(),
                BTreeMap::new(),
            )),
            "frozen trial anchor"
        );
    }

    // Same seed and empty Views: the old start keeps the e=0 band for every
    // job of family 5; the new start splits it and changes the Draw.
    let mut early = exams.clone();
    let mut late = exams.clone();
    let view_old = first
        .rebuild_view(&mut early, &[], |_| unreachable!())
        .unwrap();
    let view_new = second
        .rebuild_view(&mut late, &[], |_| unreachable!())
        .unwrap();
    let old_claim = claimed(&first, &active.order, view_old, &before);
    let new_claim = claimed(&second, &active.order, view_new, &after);
    let old_draw = first
        .release(buried(&first), view_old, &old_claim.proof, old_claim.claim)
        .unwrap();
    let new_draw = second
        .release(buried(&second), view_new, &new_claim.proof, new_claim.claim)
        .unwrap();
    assert_eq!(old_draw.rows(), 2664);
    assert_eq!(new_draw.rows(), 2664);
    assert_eq!(first.schedule().bands().len(), 32);
    assert_eq!(second.schedule().bands().len(), 33);
    // Families 0..4 hold 4 short bands of 32 and the retrieval band of 128.
    let family5 = 1544 + 4 * 32 + 128;
    for (position, old_level, new_level, old_i, new_i) in [
        (family5, 0, 0, 0, 0),
        (family5 + 15, 0, 0, 15, 15),
        (family5 + 16, 0, 1, 16, 0),
        (family5 + 31, 0, 1, 31, 15),
    ] {
        let (a, b) = (
            old_draw.job(position).unwrap(),
            new_draw.job(position).unwrap(),
        );
        assert_eq!((a.family, a.level, a.ordinal), (5, old_level, old_i));
        assert_eq!((b.family, b.level, b.ordinal), (5, new_level, new_i));
    }
    // Draw 2 binds the Plan: a substituted Plan is refused even when its
    // bytes are well framed, and the stored selections differ by start.
    assert_ne!(old_draw.id(), new_draw.id());
    old_draw.check_wire(&old_claim.wire).unwrap();
    let substituted = draw2_bytes(&old_draw.stored().encode_to_vec(), &after);
    assert!(OutcomeDraw::decode_exact(&substituted, &registry).is_ok());
    assert!(matches!(
        old_draw.check_wire(&substituted),
        Err(Failure::Encoding(nacre_codec::Error::InvalidValue(
            "outcome draw binding"
        )))
    ));

    // A scheduled transition at 745 opens no start there, cancels both
    // live starts and restarts j = 0 on the child, with the reset Plan.
    let switch = Start {
        reset: 745,
        transition: 745,
        plan: &before,
        ..old
    };
    assert!(
        FrozenTrial::open(&switch.anchor(744), true)
            .unwrap()
            .is_none()
    );
    assert!(first.due(761, 0).unwrap());
    assert!(!first.due(761, 745).unwrap());
    assert!(!second.due(762, 745).unwrap());
    let child = switch.open(745);
    assert_eq!((child.context().start, child.context().trial), (746, 0));
    assert!(child.due(763, 745).unwrap());
    assert_eq!(
        invalid(first.land::<Fixture>(761, 745, None)),
        "trial landing"
    );
}

#[test]
fn view_rebuild_empty_and_opening_order() {
    let registry = roster(|_| true);
    let active = active_rules(&registry);
    let exams = exams();
    let pool = exams.active().pins().pool;
    let plan = Plan::new(&registry, 1, vec![0; 32]).unwrap();
    let start = Start {
        active: &active,
        registry: &registry,
        plan: &plan,
        pool,
        reset: 0,
        transition: 0,
        capacity: Exponents::default(),
    };
    let frozen = start.open(19);
    let Calendar { c, s, .. } = Calendar::new(&active.order, 0, 20).unwrap();
    assert_eq!((c, s), (21, 24));

    // Empty View: version-1 base plus a zero count, H("exam-view", ...).
    let mut empty_history = exams.clone();
    let empty = frozen
        .rebuild_view(&mut empty_history, &[], |_| unreachable!())
        .unwrap();
    let mut expected = vec![1, 0];
    expected.extend(pool);
    expected.push(0);
    assert_eq!(empty.view().encode_to_vec(), expected);
    assert_eq!(empty.view().hash(), h(HashContext::ExamView, &expected));
    let empty_claim = claimed(&frozen, &active.order, empty, &plan);
    let empty_draw = frozen
        .release(
            buried(&frozen),
            empty,
            &empty_claim.proof,
            empty_claim.claim,
        )
        .unwrap();
    assert_eq!(empty_draw.id(), empty_claim.claim.draw);
    assert_eq!(empty_claim.wire.len(), 112_819);
    assert_eq!(empty_draw.draw().base.pool, empty.view().hash());
    assert_eq!(empty_draw.stored().items().len(), 1544);

    // Openings at c+1 (two) and s−1 (one), in height and execution order.
    let txs: Vec<_> = b"QWS"
        .iter()
        .enumerate()
        .map(|(i, &symbol)| opening_tx(pool, i as u64, symbol))
        .collect();
    let ids: Vec<Hash> = txs.iter().map(|tx| h(HashContext::Tx, tx)).collect();
    let placed = [(c + 1, 0), (c + 1, 3), (s - 1, 1)];
    let lookup = |placed| openings(&ids, &txs, placed);
    for (order, heights, error) in [
        ([1, 0, 2], placed, "opening order"),
        ([0, 2, 1], placed, "opening order"),
        (
            [0, 1, 2],
            [(c, 0), (c + 1, 0), (s - 1, 0)],
            "opening height",
        ),
        (
            [0, 1, 2],
            [(c + 1, 0), (c + 1, 1), (s, 0)],
            "opening height",
        ),
        (
            [0, 1, 2],
            [(c + 1, 0), (c + 1, 1), (c + 1, 1)],
            "opening order",
        ),
    ] {
        let agreed: Vec<_> = order.iter().map(|&i| ids[i]).collect();
        let mut history = exams.clone();
        assert!(
            matches!(
                frozen.rebuild_view(&mut history, &agreed, lookup(heights)),
                Err(Failure::Exam(nacre_exam::Error::Invalid(message))) if message == error
            ),
            "{order:?} at {heights:?}"
        );
        // No partial effect: the same history still records the exact View.
        let view = frozen
            .rebuild_view(&mut history, &ids, lookup(placed))
            .unwrap();
        assert_eq!(view.view().posts(), &ids[..]);
    }
    // A missing opening waits.
    let mut history = exams.clone();
    assert!(matches!(
        frozen.rebuild_view(&mut history, &ids, |_| Ok(None)),
        Err(Failure::Pending)
    ));

    let mut posted_history = exams.clone();
    let posted = frozen
        .rebuild_view(&mut posted_history, &ids, lookup(placed))
        .unwrap();
    assert_eq!(posted.openings().len(), 3);
    let mut framed = vec![1, 0];
    framed.extend(pool);
    framed.push(3);
    ids.iter().for_each(|id| framed.extend(id));
    assert_eq!(posted.view().hash(), h(HashContext::ExamView, &framed));
    let posted_claim = claimed(&frozen, &active.order, posted, &plan);
    let posted_draw = frozen
        .release(
            buried(&frozen),
            posted,
            &posted_claim.proof,
            posted_claim.claim,
        )
        .unwrap();
    // A changed View changes Draw 2 even though the generated jobs agree.
    assert_eq!(posted_claim.claim.seed, empty_claim.claim.seed);
    assert_ne!(posted_draw.id(), empty_draw.id());
    for position in [1544, 1544 + 63, 2103] {
        assert_eq!(
            posted_draw.job(position).unwrap(),
            empty_draw.job(position).unwrap()
        );
    }
    // Each View serves only its own release.
    let mut swapped = posted_claim.claim;
    swapped.view = empty.view().hash();
    assert_eq!(
        invalid(frozen.release(buried(&frozen), posted, &posted_claim.proof, swapped)),
        "trial View"
    );
    swapped.view = posted.view().hash();
    swapped.draw = empty_draw.id();
    assert_eq!(
        invalid(frozen.release(buried(&frozen), posted, &posted_claim.proof, swapped)),
        "changed draw"
    );

    // Another start's View and another base are refused.
    let other = start.open(20);
    assert_eq!(
        invalid(other.release(
            buried(&other),
            posted,
            &posted_claim.proof,
            posted_claim.claim
        )),
        "trial draw context"
    );
    let mut other_claim = posted_claim.claim;
    other_claim.context = other.context();
    other_claim.input_height = other.heights().draw_input;
    other_claim.input_block = block(other.heights().draw_input);
    assert_eq!(
        invalid(other.release(buried(&other), posted, &posted_claim.proof, other_claim)),
        "frozen View"
    );
    let pool3 = Start {
        pool: active.pool.pool(),
        ..start
    }
    .open(19);
    let mut untouched = exams.clone();
    assert_eq!(
        invalid(pool3.rebuild_view(&mut untouched, &[], |_| unreachable!())),
        "frozen View base"
    );
    assert!(untouched.view(pool3.exam_trial()).is_none());
    assert_eq!(
        invalid(pool3.release(buried(&pool3), empty, &empty_claim.proof, empty_claim.claim)),
        "frozen View"
    );
}

#[test]
fn active_openings_bind_draw_two_even_at_zero_scale() {
    let registry = roster(|id| id == 0);
    let active = active_rules(&registry);
    for scale in [0, 1] {
        let mut history = exams();
        let pool = history.active().pins().pool;
        let plan = Plan::new(&registry, scale, vec![0; 32]).unwrap();
        let frozen = Start {
            active: &active,
            registry: &registry,
            plan: &plan,
            pool,
            reset: 0,
            transition: 0,
            capacity: Exponents::default(),
        }
        .open(19);
        let view = frozen
            .rebuild_view(&mut history, &[], |_| unreachable!())
            .unwrap();
        let good = claimed(&frozen, &active.order, view, &plan);
        let (opening, binding) = reveal(frozen.context(), [0x44; 32], good.claim.draw);
        let wire = opening.wire_for(TrainingVersion::Active);
        let decoded = RevealCore::decode_for(
            &mut nacre_codec::Reader::new(&wire),
            TrainingVersion::Active,
        )
        .unwrap();
        for checked in [frozen.heights().buried, frozen.heights().landing - 1] {
            let released = frozen
                .release(
                    Burial {
                        checked,
                        ..buried(&frozen)
                    },
                    view,
                    &good.proof,
                    good.claim,
                )
                .unwrap();
            released.check_reveal(decoded, binding).unwrap();
            let preview_draw = view.draw(good.claim.seed).unwrap().hash();
            assert_eq!(
                decoded.check_for(binding, good.claim, preview_draw, TrainingVersion::Active),
                Err(TrialError::Draw),
                "scale {scale}, height {checked}",
            );
        }
        assert!(RevealCore::decode_exact(&wire).is_err());
    }
}

#[test]
fn delay_release_burial_and_changed_net() {
    let registry = roster(|_| true);
    let active = active_rules(&registry);
    let exams = exams();
    let pool = exams.active().pins().pool;
    let plan = Plan::new(&registry, 2, vec![0; 32]).unwrap();
    let start = Start {
        active: &active,
        registry: &registry,
        plan: &plan,
        pool,
        reset: 0,
        transition: 0,
        capacity: Exponents::default(),
    };
    let frozen = start.open(19);
    let heights = frozen.heights();
    let mut history = exams.clone();
    let view = frozen
        .rebuild_view(&mut history, &[], |_| unreachable!())
        .unwrap();
    let good = claimed(&frozen, &active.order, view, &plan);
    let s = heights.draw_input;

    // The 06 recurrence by hand: four segments of 32 draw-steps.
    let mut domain = vec![1, 0];
    domain.extend(NT1.to_le_bytes());
    domain.extend(0u32.to_le_bytes());
    domain.extend(s.to_le_bytes());
    let mut x = h(HashContext::DrawInput, &[&domain[..], &block(s)].concat());
    let mut ends = Vec::new();
    for _ in 0..4 {
        for _ in 0..32 {
            x = h(HashContext::DrawStep, &[&[1, 0], &x[..]].concat());
        }
        ends.push(x);
    }
    assert_eq!(good.proof.ends(), &ends[..]);
    assert_eq!(
        good.claim.seed,
        h(HashContext::Seed, &[&domain[..], &x].concat())
    );

    // Released only after s+K checked descendants. A short branch waits
    // before the delay is checked, even for a broken proof.
    let broken = DelayProof::new(vec![[0; 32]; 4], &active.order).unwrap();
    for checked in [s, heights.buried - 1] {
        let early = Burial {
            checked,
            block_at_s: Some(block(s)),
        };
        assert!(matches!(
            frozen.release(early, view, &broken, good.claim),
            Err(Failure::Pending)
        ));
    }
    let released = frozen
        .release(buried(&frozen), view, &good.proof, good.claim)
        .unwrap();
    assert_eq!(released.claim(), good.claim);
    assert!(Arc::ptr_eq(released.terms(), &frozen));
    frozen
        .release(
            Burial {
                checked: heights.landing - 1,
                block_at_s: Some(block(s)),
            },
            view,
            &good.proof,
            good.claim,
        )
        .unwrap();

    // Wrong burial: the block at s is unknown (wait) or another block.
    assert!(matches!(
        frozen.release(
            Burial {
                checked: heights.buried,
                block_at_s: None,
            },
            view,
            &broken,
            good.claim,
        ),
        Err(Failure::Pending)
    ));
    let other_block = Burial {
        checked: heights.buried,
        block_at_s: Some(block(s + 1)),
    };
    assert_eq!(
        invalid(frozen.release(other_block, view, &broken, good.claim)),
        "draw block"
    );
    // The draw input is at s after c: neither c, s−1 nor s+1.
    for height in [heights.close, s - 1, s + 1] {
        let mut claim = good.claim;
        claim.input_height = height;
        assert_eq!(
            invalid(frozen.release(buried(&frozen), view, &good.proof, claim)),
            "trial draw context"
        );
    }

    // The complete proof: a missing or changed end fails, then the seed.
    assert!(DelayProof::new(ends[..3].to_vec(), &active.order).is_err());
    let six = DelayProof::new(
        [ends.clone(), ends[..1].to_vec()].concat(),
        &OrderParameters::private_tiny()
            .with_values(&[(6, "Segments", 5)])
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        codec(frozen.release(buried(&frozen), view, &six, good.claim)),
        nacre_codec::Error::InvalidValue("delay segment count")
    );
    for changed in 0..4 {
        let mut bad = ends.clone();
        bad[changed][31] ^= 1;
        let bad = DelayProof::new(bad, &active.order).unwrap();
        assert_eq!(
            codec(frozen.release(buried(&frozen), view, &bad, good.claim)),
            nacre_codec::Error::InvalidValue("delay segment end")
        );
    }
    let mut seed = good.claim;
    seed.seed[0] ^= 1;
    assert_eq!(
        invalid(frozen.release(buried(&frozen), view, &good.proof, seed)),
        "delay seed"
    );

    // Changed Net: another fork or network changes the context, the delay
    // input, the seed and the draw.
    for net in [(NT1, 1), (u32::from_le_bytes(*b"NT2\0"), 0)] {
        let changed = FrozenTrial::open(
            &Anchor {
                net,
                ..start.anchor(19)
            },
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            invalid(changed.release(buried(&changed), view, &good.proof, good.claim)),
            "trial draw context"
        );
        let mut moved = good.claim;
        moved.context = changed.context();
        assert_eq!(
            codec(changed.release(buried(&changed), view, &good.proof, moved)),
            nacre_codec::Error::InvalidValue("delay segment end")
        );
        let own = claimed(&changed, &active.order, view, &plan);
        assert_ne!(own.claim.seed, good.claim.seed);
        assert_ne!(own.claim.draw, good.claim.draw);
        let released = changed
            .release(buried(&changed), view, &own.proof, own.claim)
            .unwrap();
        assert_ne!(
            released.job(1544).unwrap(),
            frozen_job(&frozen, &good, 1544)
        );
        let (reveal, binding) = reveal(good.claim.context, [0x44; 32], own.claim.draw);
        assert_eq!(
            invalid(released.check_reveal(reveal, binding)),
            "reveal opening"
        );
    }
}

fn frozen_job(frozen: &FrozenTrial, claimed: &Claimed, position: u64) -> GenerationKey {
    frozen.schedule().job(claimed.claim.seed, position).unwrap()
}

#[test]
fn mismatched_reveal_and_idle_landing() {
    let registry = roster(|_| true);
    let active = active_rules(&registry);
    let exams = exams();
    let pool = exams.active().pins().pool;
    let plan = Plan::new(&registry, 2, vec![0; 32]).unwrap();
    let start = Start {
        active: &active,
        registry: &registry,
        plan: &plan,
        pool,
        reset: 0,
        transition: 0,
        capacity: Exponents::default(),
    };
    let frozen = start.open(19);
    let b = frozen.heights().landing;
    let mut history = exams.clone();
    let view = frozen
        .rebuild_view(&mut history, &[], |_| unreachable!())
        .unwrap();
    let good = claimed(&frozen, &active.order, view, &plan);
    let context = frozen.context();
    let commits = [[0x41; 32], [0x42; 32]];
    let reveals: Vec<_> = commits
        .iter()
        .map(|&commit| reveal(context, commit, good.claim.draw))
        .collect();
    let root = registration_root(&commits).unwrap();

    // Idle landing at b: no View, delay, draw or job.
    let jobs = derived_jobs();
    let idle = frozen.land::<Fixture>(b, 0, None).unwrap();
    assert!(matches!(idle, Landed::Idle));
    assert_eq!(idle.rows(), None);
    assert_eq!(derived_jobs(), jobs);
    for height in [b - 1, b + 1] {
        assert_eq!(
            invalid(frozen.land::<Fixture>(height, 0, None)),
            "trial landing"
        );
        assert_eq!(
            invalid(frozen.land(
                height,
                0,
                Some(improvement(&frozen, view, &good, &reveals, root, 2))
            )),
            "trial landing"
        );
    }

    // Some lists 1..slots openings under the exact root.
    assert_eq!(
        invalid(frozen.land(b, 0, Some(improvement(&frozen, view, &good, &[], root, 2)))),
        "slot count"
    );
    assert_eq!(
        invalid(frozen.land(
            b,
            0,
            Some(improvement(&frozen, view, &good, &reveals, root, 1))
        )),
        "slot count"
    );
    let repeated = [reveals[0], reveals[0]];
    assert_eq!(
        invalid(frozen.land(
            b,
            0,
            Some(improvement(
                &frozen,
                view,
                &good,
                &repeated,
                registration_root(&[commits[0]; 2]).unwrap(),
                2
            ))
        )),
        "repeated registration"
    );
    assert_eq!(
        invalid(frozen.land(
            b,
            0,
            Some(improvement(
                &frozen,
                view,
                &good,
                &reveals,
                registration_root(&commits[..1]).unwrap(),
                2
            ))
        )),
        "registration root"
    );
    let landed = frozen
        .land(
            b,
            0,
            Some(improvement(&frozen, view, &good, &reveals, root, 2)),
        )
        .unwrap();
    let Landed::Regular(released) = landed else {
        panic!("expected a regular landing");
    };
    assert_eq!(released.rows(), 2664);
    assert_eq!(released.id(), good.claim.draw);

    // Mismatched Reveal: the policy-0 Draw, a Draw 2 on another Plan or
    // another View, a v6 hiding commitment, or another context.
    let stored_id = released.stored().hash();
    let other_plan = Plan::new(&registry, 4, vec![0; 32]).unwrap();
    let other_draw = h(
        HashContext::ExamItems,
        &draw2_bytes(&released.stored().encode_to_vec(), &other_plan),
    );
    for draw in [stored_id, other_draw, [0; 32]] {
        let wrong = [reveals[0], reveal(context, commits[1], draw)];
        assert_eq!(
            invalid(frozen.land(
                b,
                0,
                Some(improvement(&frozen, view, &good, &wrong, root, 2))
            )),
            "reveal draw"
        );
        let (core, binding) = reveal(context, commits[0], draw);
        assert_eq!(invalid(released.check_reveal(core, binding)), "reveal draw");
    }
    let (core, mut binding) = reveals[0];
    binding.hidden = h(
        HashContext::CommitHide,
        &hiding_preimage_for(
            context,
            core.author,
            core.salt,
            core.payload,
            TrainingVersion::Prepared,
        ),
    );
    assert_eq!(
        invalid(released.check_reveal(core, binding)),
        "reveal opening"
    );
    for changed in [
        TrainingContext {
            trial: context.trial + 1,
            ..context
        },
        TrainingContext {
            anchor: block(18),
            ..context
        },
        TrainingContext {
            net: (NT1, 1),
            ..context
        },
    ] {
        let (core, binding) = reveal(changed, commits[0], good.claim.draw);
        assert_eq!(
            invalid(released.check_reveal(core, binding)),
            "reveal opening"
        );
    }
    assert_eq!(
        reveals[0].0.check_for(
            reveals[0].1,
            good.claim,
            good.claim.draw,
            TrainingVersion::Active
        ),
        Ok(())
    );
    assert_eq!(
        RevealCore {
            draw: stored_id,
            ..reveals[0].0
        }
        .check_for(
            reveals[0].1,
            good.claim,
            good.claim.draw,
            TrainingVersion::Active
        ),
        Err(TrialError::Draw)
    );

    // Registration order: (7:u16, Net, anchor, trial, seed, core ID).
    let core_id = [0x61; 32];
    let mut preimage = vec![7, 0];
    preimage.extend(NT1.to_le_bytes());
    preimage.extend(0u32.to_le_bytes());
    preimage.extend(context.anchor);
    preimage.extend(context.trial.to_le_bytes());
    preimage.extend(good.claim.seed);
    preimage.extend(core_id);
    let key = released.order_key(20, core_id);
    assert_eq!(
        key,
        (20, h(HashContext::RegistrationOrder, &preimage), core_id)
    );
    assert_ne!(
        key.1,
        registration_order_for(context, good.claim.seed, core_id, TrainingVersion::Prepared)
    );

    // An idle landing never reaches the delay or the View, even when
    // neither exists yet; a zero-scale draw has stored rows only.
    let zero = Plan::new(&registry, 0, vec![3; 32]).unwrap();
    let flat = Start {
        plan: &zero,
        ..start
    }
    .open(19);
    let jobs = derived_jobs();
    assert!(matches!(
        flat.land::<Fixture>(b, 0, None).unwrap(),
        Landed::Idle
    ));
    let mut history = exams.clone();
    let view = flat
        .rebuild_view(&mut history, &[], |_| unreachable!())
        .unwrap();
    let zero_claim = claimed(&flat, &active.order, view, &zero);
    let zero_draw = flat
        .release(buried(&flat), view, &zero_claim.proof, zero_claim.claim)
        .unwrap();
    assert_eq!(zero_draw.rows(), 1544);
    assert_eq!(derived_jobs(), jobs);
    assert!(matches!(
        zero_draw.job(1544),
        Err(Failure::Encoding(nacre_codec::Error::InvalidValue(
            "generated position"
        )))
    ));
}

/// Independent bands: enabled families in registry order, a = 16 or 64,
/// N = a·r, split in halves at e = 0 and e = d[k] when d[k] > 0.
fn expected_bands(registry: &Registry, plan: &Plan) -> Vec<(u64, u16, u8, u64, u64)> {
    let mut first = 1544;
    let mut bands = Vec::new();
    if plan.scale() == 0 {
        return bands;
    }
    for (family, &level) in registry.families().iter().zip(plan.levels()) {
        if !family.enabled {
            continue;
        }
        let a: u64 = if family.class == FamilyClass::Retrieval {
            64
        } else {
            16
        };
        let jobs = a * u64::from(plan.scale());
        let levels: &[u8] = if level == 0 { &[0] } else { &[0, level] };
        let quota = jobs / levels.len() as u64;
        for &e in levels {
            bands.push((family.id, family.generator, e, first, quota));
            first += quota;
        }
    }
    bands
}

#[test]
fn every_band_edge_by_random_access() {
    let all = roster(|_| true);
    let retrieval_only = roster(|id| id == 3);
    let mut generators = all.families().to_vec();
    generators[7].generator = 2;
    generators[9].enabled = false;
    let generators = Registry::new(generators).unwrap();
    let mixed: Vec<u8> = (0..32).map(|k| (k % 8) as u8).collect();
    let mut disabled_raised = vec![0; 32];
    disabled_raised[9] = 5;
    let cases: Vec<(&Registry, Plan, u64)> = vec![
        (&all, Plan::new(&all, 1, vec![0; 32]).unwrap(), 2104),
        (&all, Plan::new(&all, 2, mixed.clone()).unwrap(), 2664),
        (&all, Plan::new(&all, 8192, vec![7; 32]).unwrap(), 4_589_064),
        (
            &retrieval_only,
            Plan::new(&retrieval_only, 2, vec![3; 32]).unwrap(),
            1544 + 128,
        ),
        (
            &generators,
            Plan::new(&generators, 1, disabled_raised).unwrap(),
            2104 - 16,
        ),
        (
            &generators,
            Plan::new(&generators, 4, mixed).unwrap(),
            1544 + 4 * 544,
        ),
    ];
    let exams = exams();
    let pool = exams.active().pins().pool;
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for (registry, plan, rows) in &cases {
        let active = active_rules(registry);
        let frozen = Start {
            active: &active,
            registry,
            plan,
            pool,
            reset: 0,
            transition: 0,
            capacity: Exponents::default(),
        }
        .open(19);
        let mut history = exams.clone();
        let view = frozen
            .rebuild_view(&mut history, &[], |_| unreachable!())
            .unwrap();
        let good = claimed(&frozen, &active.order, view, plan);
        let released = frozen
            .release(buried(&frozen), view, &good.proof, good.claim)
            .unwrap();
        assert_eq!(released.rows(), *rows);
        let bands = expected_bands(registry, plan);
        assert_eq!(bands.len(), frozen.schedule().bands().len());
        assert_eq!(
            bands
                .last()
                .map_or(1544, |&(_, _, _, first, quota)| first + quota),
            *rows
        );
        // Both ends of every band and their outer neighbors, in a random
        // order, never by walking the panel.
        let mut probes: Vec<_> = bands
            .iter()
            .flat_map(|&(_, _, _, first, quota)| {
                [first - 1, first, first + quota - 1, first + quota]
            })
            .chain([1543, *rows, u64::MAX])
            .collect();
        for i in (1..probes.len()).rev() {
            probes.swap(i, (next() % (i as u64 + 1)) as usize);
        }
        for position in probes {
            let expected = bands
                .iter()
                .find(|&&(_, _, _, first, quota)| (first..first + quota).contains(&position));
            match (released.job(position), expected) {
                (Ok(key), Some(&(family, generator, level, first, _))) => {
                    assert_eq!(
                        key,
                        GenerationKey {
                            generator,
                            seed: good.claim.seed,
                            family,
                            level,
                            ordinal: (position - first) as u32,
                        },
                        "position {position}"
                    );
                }
                (
                    Err(Failure::Encoding(nacre_codec::Error::InvalidValue("generated position"))),
                    None,
                ) => assert!(position < 1544 || position >= *rows),
                (result, expected) => {
                    panic!("position {position}: {:?} vs {expected:?}", result.ok())
                }
            }
        }
    }

    // The indexed word: generator, seed, family, e, i, stream, j only.
    let key = GenerationKey {
        generator: 2,
        seed: SEED,
        family: 7,
        level: 6,
        ordinal: 31,
    };
    let mut preimage = 2u16.to_le_bytes().to_vec();
    preimage.extend(SEED);
    preimage.extend(7u64.to_le_bytes());
    preimage.push(6);
    preimage.extend(31u32.to_le_bytes());
    preimage.push(255);
    preimage.extend(u32::MAX.to_le_bytes());
    assert_eq!(
        key.word(255, u32::MAX).unwrap(),
        h(HashContext::ExamGenerate, &preimage)
    );
}
