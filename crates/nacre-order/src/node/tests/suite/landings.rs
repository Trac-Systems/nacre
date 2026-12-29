//! The Python producer's mined tiny landing bytes through Rust framing, delayed
//! Draw, work, package, result root and endpoint commitment checks.
use super::super::*;
use crate::node::body::{BodyBounds, BodyPrefix};
use crate::node::policy1::columns::{self, StoredEntry};
use crate::{BlockVersion, DrawInput, HeaderEnvelope};
use nacre_codec::{h, merkle_root_iter};
use nacre_rules::capacity::WireLimits;
use nacre_rules::outcome::{Family, OutcomeDraw, PairedBand, Plan, Registry, score_outcomes};
use serde::Deserialize;

#[derive(Deserialize)]
struct Expected {
    block: String,
    ancestor_model: String,
    draw: String,
    enabled: Vec<u64>,
    height: u64,
    rows: u64,
    target: u64,
    gain: u64,
    bond: u128,
    state: String,
    columns: Vec<[String; 2]>,
}

fn assert_landing(name: &str, scale: u32, comparisons: usize) {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../reference/traces-node/landings")
        .join(name);
    let load = |name: &str| std::fs::read(fixture.join(name)).unwrap();
    let expected: Expected = serde_json::from_slice(&load("expected.json")).unwrap();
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
    let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
    let envelope = HeaderEnvelope::decode_bounded(&load("landing.header"), &rules.order).unwrap();
    let header = envelope.fields();
    assert_eq!(envelope.version(), BlockVersion::Active);
    assert_eq!(envelope.id(), parse_hash(&expected.block).unwrap());
    assert_eq!(header.parameters, table.hash());
    assert_eq!(header.state, parse_hash(&expected.state).unwrap());
    assert_eq!(header.height, expected.height);
    assert_eq!(header.last_target, expected.target);
    assert_eq!(header.gain, expected.gain);
    assert_eq!(header.item_count, expected.rows);
    assert_eq!(header.bond, expected.bond);
    assert_eq!(header.score_auth.is_some(), header.bond != 0);

    let body = load("landing.body");
    assert_eq!(header.body_id, h(HashContext::BlockBody, &body));
    let bounds = WireLimits {
        body: 4 * (1 << 20),
        payload: 1 << 30,
        block: 2 * (1 << 30),
    };
    let (prefix, items, detached) = BodyPrefix::read(
        &body,
        header,
        &rules,
        &BTreeMap::new(),
        &BodyBounds {
            live: bounds,
            landing: Some(bounds),
            max_edits: comparisons as u64,
            migration: false,
        },
        envelope.version(),
    )
    .unwrap();
    assert!(prefix.transition.is_none());
    assert!(prefix.registrations.is_empty());
    assert!(prefix.txs.is_empty());
    let improvement = prefix.improvement.unwrap();
    assert_eq!(improvement.edits.len(), comparisons);
    let trial = improvement.trial;
    let ancestry = load("ancestry.nbe");
    let mut ancestry = Reader::new(&ancestry);
    let mut previous = HeaderEnvelope::read(&mut ancestry).unwrap();
    assert_eq!(previous.fields().height, trial.draw_height);
    assert_eq!(previous.id(), trial.draw_block);
    let work_key = load("work-key.nbe").try_into().unwrap();
    previous.verify_work(&work_key).unwrap();
    let input = DrawInput {
        network: header.network,
        fork: header.fork,
        s: trial.draw_height,
        block_id: previous.id(),
    };
    assert_eq!(
        trial.delay.verify(&input, &rules.order).unwrap().hash(),
        trial.seed
    );
    while ancestry.remaining() > 0 {
        let next = HeaderEnvelope::read(&mut ancestry).unwrap();
        assert_eq!(next.fields().parent, previous.id());
        assert_eq!(next.fields().height, previous.fields().height + 1);
        assert_eq!(next.fields().genesis, header.genesis);
        previous = next;
    }
    assert_eq!(header.parent, previous.id());
    assert_eq!(header.height, previous.fields().height + 1);
    assert!(header.height > trial.draw_height + rules.order.get("K"));
    envelope.verify_work(&work_key).unwrap();

    let mut selected = Vec::new();
    let mut models = vec![parse_hash(&expected.ancestor_model).unwrap()];
    assert_eq!(models[0], previous.fields().model);
    let mut package = body.clone();
    for edit in &improvement.edits {
        let commit = load(format!("commitments/{}.nbe", hex(&edit.opening.commit)).as_str());
        assert_eq!(h(HashContext::Commit, &commit), edit.opening.commit);
        assert_eq!(edit.opening.draw, improvement.draw);
        let payload = load(format!("payloads/{}.nbe", hex(&edit.opening.payload)).as_str());
        assert_eq!(h(HashContext::EditPayload, &payload), edit.opening.payload);
        assert_eq!(payload.len() as u64, edit.opening.length);
        package.extend(payload);
        selected.push(edit.opening.commit);
        models.push(edit.after);
    }
    assert_eq!(merkle_root_iter(selected), improvement.root);
    assert_eq!(models.last(), Some(&header.model));
    assert_eq!(header.package_bytes, body.len() as u64 + detached as u64);
    assert_eq!(header.package_bytes, package.len() as u64);
    assert_eq!(merkle_root_iter(package.chunks(1 << 20)), header.part_root);

    let registry = Registry::new(
        Registry::launch()
            .families()
            .iter()
            .map(|&family| Family {
                enabled: expected.enabled.contains(&family.id),
                ..family
            })
            .collect(),
    )
    .unwrap();
    let raw = load("draw.nbe");
    let draw = OutcomeDraw::decode_exact(&raw, &registry).unwrap();
    assert_eq!(draw.hash(), improvement.draw);
    assert_eq!(draw.hash(), parse_hash(&expected.draw).unwrap());
    assert_eq!(
        (draw.base.seed, draw.base.pool),
        (trial.seed, improvement.view)
    );
    assert_eq!(draw.plan.scale(), scale);
    assert_eq!(raw.len(), 112_819);
    let schedule = draw.plan.schedule(&registry).unwrap();
    let ordinals = load("ordinals.nbe");
    let mut ordinals = Reader::new(&ordinals);
    let stored: Vec<_> = draw
        .base
        .rows
        .as_slice()
        .iter()
        .map(|row| StoredEntry {
            kind: row.kind,
            ordinal: u32::decode(&mut ordinals).unwrap(),
        })
        .collect();
    assert_eq!(ordinals.remaining(), 0);
    let layout = columns::RowLayout::regular(draw.hash(), &stored, &schedule).unwrap();
    let found = columns::scan(
        items.remaining_bytes(),
        &layout,
        1,
        &models,
        header.item_count,
        &header.item_root,
    )
    .unwrap();
    assert_eq!(found.count, schedule.rows() * comparisons as u64);
    assert_eq!(found.comparisons.len(), expected.columns.len());
    for (checked, scores) in found.comparisons.iter().zip(&expected.columns) {
        assert_eq!(checked.before_scores, parse_hash(&scores[0]).unwrap());
        assert_eq!(checked.after_scores, parse_hash(&scores[1]).unwrap());
    }
    for adjacent in found.comparisons.windows(2) {
        assert_eq!(adjacent[0].after_scores, adjacent[1].before_scores);
    }
}

fn hex(hash: &Hash) -> String {
    use std::fmt::Write;
    hash.iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        })
}

#[test]
fn mined_landing_archives_match_python_commitments() {
    assert_landing("zero-bond", 0, 1);
    assert_landing("funded", 1, 2);
}

#[test]
fn simulated_retrieval_answer_credit_crosses_admission_threshold() {
    let registry = Registry::new(
        Registry::launch()
            .families()
            .iter()
            .map(|&family| Family {
                enabled: true,
                ..family
            })
            .collect(),
    )
    .unwrap();
    let schedule = Plan::new(&registry, 1, vec![0; 32])
        .unwrap()
        .schedule(&registry)
        .unwrap();
    assert_eq!(schedule.rows(), 2104);
    let vectors: Vec<[u32; 5]> = serde_json::from_str(include_str!(
        "../../../../../../reference/traces-node/landings/simulated-retrieval.json"
    ))
    .unwrap();
    for [wins, quality, se, threshold, passed] in vectors {
        let counts: Vec<_> = schedule
            .bands()
            .iter()
            .map(|band| PairedBand {
                wins: if band.family().id == 3 { wins } else { 0 },
                losses: 0,
                both_pass: 0,
            })
            .collect();
        let result = score_outcomes(&schedule, [0, 0], 0, &counts).unwrap();
        assert!(result.guards_pass);
        assert_eq!(result.gain(), i128::from(quality));
        assert_eq!(result.standard_error, u128::from(se));
        assert_eq!(4295 + 8 * se, threshold);
        assert_eq!(u32::from(quality >= threshold), passed);
    }
}
