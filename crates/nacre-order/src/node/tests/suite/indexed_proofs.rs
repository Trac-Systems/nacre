use std::cell::Cell;

use nacre_codec::{
    Decode, Encode, Error, Hash, HashContext, ListProof, Reader, VarU64, h, merkle_root,
};
use nacre_rules::outcome::{Plan, Registry, Schedule};
use serde_json::Value;

use crate::node::{
    Failure,
    policy1::{
        proof::RetainedProofs,
        row::{ItemRows, ItemWriter, RowLayout},
    },
};
use crate::{BlockVersion, ComparisonShape, HeaderEnvelope, OrderParameters};

const STORED: u64 = nacre_exam::DRAW_ROWS as u64;
const DISPUTE_PREFIX: usize = 34;

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&text[offset..offset + 2], 16).unwrap())
        .collect()
}

fn active_vector() -> Value {
    serde_json::from_str(include_str!(
        "../../../../../../reference/traces-node/forks/forks.json"
    ))
    .unwrap()
}

fn active_header(vector: &Value, name: &str) -> HeaderEnvelope {
    HeaderEnvelope::decode_bounded(
        &hex(&vector["blocks"][name]["header"]),
        &OrderParameters::private_tiny(),
    )
    .unwrap()
}

fn stored_schedule() -> Schedule {
    let registry = Registry::launch();
    Plan::initial(&registry).schedule(&registry).unwrap()
}

fn launch_schedule() -> Schedule {
    let mut families = Registry::launch().families().to_vec();
    for family in &mut families {
        family.enabled = true;
    }
    let registry = Registry::new(families).unwrap();
    Plan::new(&registry, 1, vec![0; registry.families().len()])
        .unwrap()
        .schedule(&registry)
        .unwrap()
}

fn honest_items(vector: &Value) -> Vec<u8> {
    let mut r = Reader::new(include_bytes!(
        "../../../../../../reference/traces-node/forks/honest-body.zre"
    ));
    let mut body = Vec::new();
    while r.remaining() != 0 {
        let literals = VarU64::decode(&mut r).unwrap().0 as usize;
        body.extend_from_slice(r.take(literals).unwrap());
        let zeros = VarU64::decode(&mut r).unwrap().0 as usize;
        body.resize(body.len() + zeros, 0);
    }
    let header = active_header(vector, "honest");
    assert_eq!(h(HashContext::BlockBody, &body), header.fields().body_id);
    let offset = vector["blocks"]["honest"]["items_offset"].as_u64().unwrap() as usize;
    body.split_off(offset)
}

fn replace(raw: &[u8], offset: usize, bytes: &[u8]) -> Vec<u8> {
    let mut wire = raw.to_vec();
    wire[offset..offset + bytes.len()].copy_from_slice(bytes);
    wire
}

#[test]
fn retained_proof_matches_python_and_binds_the_original_branch() {
    let vector = active_vector();
    let header = active_header(&vector, "honest");
    let items = honest_items(&vector);
    let draw = hex(&vector["context"]["draw"]).try_into().unwrap();
    let models: [Hash; 2] =
        ["before", "after"].map(|name| hex(&vector["context"][name]).try_into().unwrap());
    let ordinals = hex(&vector["context"]["ordinals"])
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_le_bytes)
        .collect::<Vec<_>>();
    let schedule = launch_schedule();
    let shape = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 1).unwrap();
    let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ordinals).unwrap();
    let retained = RetainedProofs::new(&header, shape, layout, draw, &models, &items).unwrap();
    let last = schedule.rows() - 1;
    assert_eq!(last, 2103);

    let first = retained.build(0).unwrap();
    assert_eq!(first, hex(&vector["collection"]["equal"]["proof"]));
    let tail = retained.build(last).unwrap();
    assert_eq!(tail, hex(&vector["later_public_proof"]["honest"]["proof"]));
    let row = retained.authenticate(&tail).unwrap();
    assert_eq!(
        (row.index, row.row.comparison, row.row.position),
        (last, 1, last)
    );
    assert_eq!((row.draw, row.models), (draw, models));
    let path_start = DISPUTE_PREFIX + row.row.raw.len();
    let path = ListProof::decode_exact(&tail[path_start..]).unwrap();
    assert_eq!(path.siblings().len(), 6);

    let alternate = hex(&vector["later_public_proof"]["proof"]);
    let mut alternate_reader = Reader::new(&alternate[DISPUTE_PREFIX..]);
    let alternate_row = layout.read_row(&mut alternate_reader, 1, last).unwrap();
    assert_eq!(alternate_row.scores, row.row.scores);
    assert_ne!(alternate_row.histories, row.row.histories);
    let same_verdict = [
        &tail[..DISPUTE_PREFIX],
        alternate_row.raw,
        &tail[path_start..],
    ]
    .concat();

    let depth_at = path_start + 18;
    let mut missing = replace(&tail, depth_at, &[5]);
    missing.truncate(missing.len() - 32);
    let mut surplus = replace(&tail, depth_at, &[7]);
    surplus.extend([0; 32]);
    let max_count_path = ListProof::new(0, u64::MAX, vec![[0; 32]; 64]).unwrap();
    let mut malicious_count =
        first[..DISPUTE_PREFIX + retained.authenticate(&first).unwrap().row.raw.len()].to_vec();
    max_count_path.encode(&mut malicious_count);
    let calls = Cell::new(0);
    let dispatch = |wire: &[u8]| {
        retained.authenticate(wire).map(|bound| {
            calls.set(calls.get() + 1);
            bound.index
        })
    };
    for bad in [
        missing,
        surplus,
        replace(&tail, path_start + 2, &(last - 1).to_le_bytes()),
        replace(&tail, DISPUTE_PREFIX + 8, &(last - 1).to_le_bytes()),
        replace(&tail, DISPUTE_PREFIX, &u64::MAX.to_le_bytes()),
        replace(&tail, 0, &2u16.to_le_bytes()),
        [&tail[..], &[0]].concat(),
        same_verdict,
        alternate.clone(),
        malicious_count,
    ] {
        assert!(dispatch(&bad).is_err());
    }
    assert_eq!(calls.get(), 0);
    assert_eq!(dispatch(&tail).unwrap(), last);
    assert_eq!(calls.get(), 1);

    let mut stale_draw = draw;
    stale_draw[0] ^= 1;
    let stale = RetainedProofs::new(&header, shape, layout, stale_draw, &models, &items).unwrap();
    assert!(matches!(
        stale.authenticate(&tail),
        Err(Failure::Invalid("item proof"))
    ));
    assert!(matches!(
        stale.build(last),
        Err(Failure::Invalid("retained item root"))
    ));
    let swapped = [models[1], models[0]];
    let wrong_models = RetainedProofs::new(&header, shape, layout, draw, &swapped, &items).unwrap();
    assert!(wrong_models.authenticate(&tail).is_err());

    // Even a path valid for the target cannot be applied to different bytes
    // returned by a retained row reader.
    let row_start = items.len() - row.row.raw.len();
    let changed = replace(&items, row_start, alternate_row.raw);
    let wrong_row = RetainedProofs::new(&header, shape, layout, draw, &models, &changed).unwrap();
    assert!(matches!(
        wrong_row.authenticate(&tail),
        Err(Failure::Invalid("retained proof row"))
    ));
    let thinking_header = active_header(&vector, "thinking");
    let thinking =
        RetainedProofs::new(&thinking_header, shape, layout, draw, &models, &changed).unwrap();
    assert_eq!(thinking.build(last).unwrap(), alternate);
    assert_eq!(
        thinking.authenticate(&alternate).unwrap().row.raw,
        alternate_row.raw
    );
}

#[test]
fn migration_zero_and_consecutive_model_pairs_use_exact_coordinates() {
    let vector = active_vector();
    let base = active_header(&vector, "honest");
    let ordinals = vec![0; STORED as usize];
    let schedule = stored_schedule();
    let models = [[3; 32], [4; 32], [6; 32]];
    let draw = [5; 32];
    for (version, result_version, schedule, first, pairs) in [
        (BlockVersion::Prepared, 2u16, None, 0, 1),
        (BlockVersion::Active, 3u16, Some(&schedule), 0, 1),
        (BlockVersion::Active, 3u16, Some(&schedule), 1, 2),
    ] {
        let shape = if first == 0 {
            ComparisonShape::migration()
        } else {
            ComparisonShape::regular(version, schedule, pairs).unwrap()
        };
        let count = STORED * pairs;
        let models = &models[..=pairs as usize];
        let layout = RowLayout::new(version, schedule, &ordinals).unwrap();
        let mut writer = ItemWriter::new(Vec::new(), shape, Some(layout)).unwrap();
        for _ in 0..pairs {
            for (kind, quota) in nacre_exam::QUOTAS.into_iter().enumerate() {
                let checks: &[u64] = match kind {
                    9 | 15 => &[0],
                    16 => &[0, 0],
                    _ => &[],
                };
                let history: &[u32] = if kind >= 17 { &[1] } else { &[] };
                for _ in 0..quota {
                    writer.push([(0, checks); 2], [history; 2]).unwrap();
                }
            }
        }
        let items = writer.finish().unwrap();
        let ids = ItemRows::new(&items, count, shape, Some(layout))
            .unwrap()
            .enumerate()
            .map(|(index, row)| {
                let pair = index / STORED as usize;
                h(
                    HashContext::ExamResult,
                    &[
                        &result_version.to_le_bytes()[..],
                        &draw,
                        &models[pair],
                        &models[pair + 1],
                        row.unwrap().raw,
                    ]
                    .concat(),
                )
            })
            .collect::<Vec<_>>();
        let mut fields = base.fields().clone();
        fields.item_count = count;
        fields.item_root = merkle_root(&ids);
        let header = HeaderEnvelope::new(version, fields);
        let retained = RetainedProofs::new(&header, shape, layout, draw, models, &items).unwrap();
        for index in (0..pairs).flat_map(|pair| [pair * STORED, (pair + 1) * STORED - 1]) {
            let proof = retained.build(index).unwrap();
            let bound = retained.authenticate(&proof).unwrap();
            let comparison = first + index / STORED;
            assert_eq!(bound.row.comparison, comparison);
            assert_eq!(bound.row.position, index % STORED);
            assert_eq!(bound.index, index);
            let path =
                ListProof::decode_exact(&proof[DISPUTE_PREFIX + bound.row.raw.len()..]).unwrap();
            assert_eq!(path, ListProof::build(&ids, index).unwrap());
            assert!(
                retained
                    .authenticate(&replace(
                        &proof,
                        DISPUTE_PREFIX,
                        &(comparison + 1).to_le_bytes()
                    ))
                    .is_err()
            );
        }
        assert!(retained.build(count).is_err());
        let mut bad = items.clone();
        bad.push(0);
        let extra = RetainedProofs::new(&header, shape, layout, draw, models, &bad).unwrap();
        assert!(matches!(
            extra.build(0),
            Err(Failure::Encoding(Error::TrailingBytes(1)))
        ));
        for count in [count - 1, count + 1, u64::MAX] {
            let mut bad_header = header.fields().clone();
            bad_header.item_count = count;
            let bad_header = HeaderEnvelope::new(version, bad_header);
            assert!(RetainedProofs::new(&bad_header, shape, layout, draw, models, &items).is_err());
        }
    }
}
