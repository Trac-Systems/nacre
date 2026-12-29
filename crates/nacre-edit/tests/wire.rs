use nacre_codec::{Decode, Encode, Reader, VarU64};
use nacre_edit::*;

const ONE: u32 = 0x3f80_0000;
const HEIGHT: u64 = 0x1020_3040_5060_7080;
const REF_PAYLOAD: &[u8] = include_bytes!("fixtures/ordinary_payload.bin");
const REF_DECLARATION: &[u8] = include_bytes!("fixtures/ordinary_declaration.bin");
const REF_RECIPE: &[u8] = include_bytes!("fixtures/recipe.bin");
const TRACE_PAYLOAD: &[u8] = include_bytes!("fixtures/trace_0_payload.bin");
const TRACE_DECLARATION: &[u8] = include_bytes!("fixtures/trace_0_declaration.bin");

fn region(tensor_id: u32, axes: &[(u32, u32)]) -> Region {
    Region {
        tensor_id: tensor_id.into(),
        slot: None,
        axes: axes.iter().map(|&(lo, hi)| Span { lo, hi }).collect(),
    }
}
fn recipe() -> Recipe {
    Recipe {
        method: "a".into(),
        probes: Vec::new(),
        data: Vec::new(),
        optimizer: "none".into(),
        settings: Vec::new(),
        seed: [0; 32],
        contributor: Origin::Script {
            builder_id: "b".into(),
        },
    }
}
fn payload(kind: Kind, operations: Vec<Op>) -> EditPayload {
    EditPayload {
        rebase: false,
        kind,
        operations,
        recipe: recipe(),
    }
}
fn zero(tensor: u32, lo: u32, hi: u32) -> Op {
    Op::Zero {
        target: ZeroTarget::Cells {
            dst: region(tensor, &[(lo, hi)]),
        },
    }
}
fn low_rank(dst: Region, rank: u16, left: Vec<u32>, right: Vec<u32>, scale: u32) -> Op {
    Op::LowRankAdd {
        dst,
        rank: rank.into(),
        left,
        right,
        scale,
    }
}

#[test]
fn python_ordinary_operations_and_model_origin() {
    let l = Limits::default();
    let probe = probe_result_hash(b"abc", &l).unwrap();
    let data = recipe_input_hash(b"abc", &l).unwrap();
    assert_eq!(
        probe,
        [
            0x16, 0x88, 0x67, 0x73, 0xbc, 0x76, 0x42, 0x36, 0xfe, 0xa9, 0xba, 0x34, 0xcc, 0xa0,
            0x53, 0x58, 0x95, 0x1d, 0x46, 0x4e, 0xf9, 0xa4, 0x7f, 0x30, 0xd8, 0xec, 0x9a, 0x84,
            0x69, 0x0a, 0x1f, 0xe1
        ]
    );
    assert_eq!(
        data,
        [
            0x30, 0xf7, 0x60, 0xeb, 0x8f, 0x7c, 0x5e, 0x11, 0x1c, 0xd7, 0xd8, 0x20, 0xee, 0x1b,
            0x71, 0xfb, 0xbf, 0x81, 0x5d, 0x01, 0xb8, 0x84, 0xe9, 0xd4, 0xfc, 0xa2, 0xb2, 0x76,
            0xe3, 0xe4, 0xc9, 0x73
        ]
    );
    let recipe = Recipe {
        method: "Méthode".into(),
        probes: vec![Probe {
            name: "probe".into(),
            config: vec![0, 255],
            result_hash: probe,
        }],
        data: vec![
            DataRef {
                content_hash: data,
                license: "CC0".into(),
                locator: Some("https://example.invalid/input".into()),
            },
            DataRef {
                content_hash: [9; 32],
                license: "MIT".into(),
                locator: None,
            },
        ],
        optimizer: "none".into(),
        settings: vec![0, 0x80],
        seed: [7; 32],
        contributor: Origin::Model {
            model_id: "test-model".into(),
            requests: ["req-z", "req-a", "req-z"].map(str::to_owned).to_vec(),
        },
    };
    assert_eq!(recipe.encode(&l).unwrap(), REF_RECIPE);
    assert_eq!(Recipe::decode(REF_RECIPE, &l).unwrap(), recipe);
    let a = region(218, &[(0, 2)]);
    let b = region(0, &[(0, 2), (0, 2)]);
    let c = region(218, &[(2, 4)]);
    let edit = EditPayload {
        rebase: false,
        kind: Kind::Merge,
        recipe,
        operations: vec![
            Op::Replace {
                dst: a.clone(),
                values: vec![0x8000_0000, 1],
            },
            low_rank(
                b,
                2,
                vec![ONE, 0, 0, ONE],
                vec![ONE, 0x8000_0001, 0, ONE],
                0x3f00_0000,
            ),
            Op::Copy { src: a, dst: c },
            zero(218, 4, 5),
        ],
    };
    let (encoded, usage) = edit.encode_with_usage(&l).unwrap();
    assert_eq!(encoded, REF_PAYLOAD);
    assert_eq!(
        usage,
        PayloadUsage {
            operations: 4,
            max_rank: 2,
            max_source_cells: 2,
            destination_cells: 9,
            values: 11,
            products: 8,
            bytes: REF_PAYLOAD.len() as u128
        }
    );
    assert_eq!(EditPayload::decode(REF_PAYLOAD, &l).unwrap(), edit);
    let declaration = edit.declaration(HEIGHT, &l).unwrap();
    assert_eq!(declaration.encode(&l).unwrap(), REF_DECLARATION);
    let ids = include_bytes!("fixtures/ordinary_ids.bin");
    assert_eq!(edit.id(&l).unwrap(), ids[..32]);
    assert_eq!(declaration.id(&l).unwrap(), ids[32..]);
    let mut changed = edit.clone();
    changed.operations.swap(0, 1);
    assert_ne!(changed.id(&l).unwrap(), edit.id(&l).unwrap());
    assert_eq!(changed.declaration(HEIGHT, &l).unwrap(), declaration);
    changed = edit.clone();
    changed.recipe.settings.push(0);
    assert_ne!(changed.id(&l).unwrap(), edit.id(&l).unwrap());

    let embedded = [REF_PAYLOAD, REF_DECLARATION, REF_RECIPE, &[42]].concat();
    let mut r = Reader::new(&embedded);
    assert_eq!(EditPayload::decode_from(&mut r, &l).unwrap(), edit);
    assert_eq!(Declaration::decode_from(&mut r, &l).unwrap(), declaration);
    assert_eq!(Recipe::decode_from(&mut r, &l).unwrap(), edit.recipe);
    assert_eq!(u8::decode(&mut r).unwrap(), 42);
    assert_eq!(r.remaining(), 0);
}

#[test]
fn exact_decode_rejects_malformed_and_nonminimal_bytes() {
    let l = Limits::default();
    for i in 0..REF_PAYLOAD.len() {
        assert!(
            EditPayload::decode(&REF_PAYLOAD[..i], &l).is_err(),
            "payload prefix {i}"
        );
    }
    for i in 0..REF_DECLARATION.len() {
        assert!(
            Declaration::decode(&REF_DECLARATION[..i], &l).is_err(),
            "declaration prefix {i}"
        );
    }
    for i in 0..REF_RECIPE.len() {
        assert!(
            Recipe::decode(&REF_RECIPE[..i], &l).is_err(),
            "recipe prefix {i}"
        );
    }
    assert!(EditPayload::decode(&[REF_PAYLOAD, &[0]].concat(), &l).is_err());
    assert!(Declaration::decode(&[REF_DECLARATION, &[0]].concat(), &l).is_err());
    assert!(Recipe::decode(&[REF_RECIPE, &[0]].concat(), &l).is_err());
    assert!(EditPayload::decode(TRACE_PAYLOAD, &l).is_err());
    assert!(Declaration::decode(TRACE_DECLARATION, &l).is_err());
    for (index, tag) in [
        (0, 1),
        (2, 255),
        (3, 2),
        (4, 0),
        (5, 255),
        (14, 2),
        (15, 0),
        (15, 4),
    ] {
        let mut bad = REF_PAYLOAD.to_vec();
        bad[index] = tag;
        assert!(
            EditPayload::decode(&bad, &l).is_err(),
            "invalid payload byte {index}={tag}"
        );
    }
    for (index, tag) in [(0, 1), (2, 2), (12, 0), (13, 2), (22, 2), (23, 0)] {
        let mut bad = REF_DECLARATION.to_vec();
        bad[index] = tag;
        assert!(
            Declaration::decode(&bad, &l).is_err(),
            "invalid declaration byte {index}={tag}"
        );
    }
    for (bytes, count_offset) in [(REF_PAYLOAD, 4), (REF_DECLARATION, 12)] {
        let next = count_offset + 1;
        let nonminimal = [
            &bytes[..count_offset],
            &[bytes[count_offset] | 0x80, 0],
            &bytes[next..],
        ]
        .concat();
        let huge = [
            &bytes[..count_offset],
            &VarU64(u64::MAX).encode_to_vec(),
            &bytes[next..],
        ]
        .concat();
        if bytes == REF_PAYLOAD {
            assert!(EditPayload::decode(&nonminimal, &l).is_err());
            assert!(EditPayload::decode(&huge, &l).is_err());
        } else {
            assert!(Declaration::decode(&nonminimal, &l).is_err());
            assert!(Declaration::decode(&huge, &l).is_err());
        }
    }
    let mut bad = REF_PAYLOAD.to_vec();
    assert_eq!(bad[24], 2);
    bad[25..29].copy_from_slice(&0x7fc0_0000u32.to_le_bytes());
    assert!(EditPayload::decode(&bad, &l).is_err());
    let mut bad = REF_PAYLOAD.to_vec();
    bad[24] = 3;
    assert!(EditPayload::decode(&bad, &l).is_err());
    let mut r = Reader::new(&REF_DECLARATION[..10]);
    let left = r.remaining();
    assert!(Declaration::decode_from(&mut r, &l).is_err());
    assert_eq!(r.remaining(), left);
}

#[test]
fn use_order_is_full_nbe_and_duplicate_reservations_fail() {
    let l = Limits::default();
    let edit = payload(Kind::Merge, vec![zero(1, 0, 1), zero(256, 0, 1)]);
    let declaration = edit.declaration(HEIGHT, &l).unwrap();
    assert_eq!(declaration.uses[0].region.tensor_id, 256); // 00 01 precedes 01 00 in LE
    let raw = declaration.encode(&l).unwrap();
    assert_eq!(raw.len(), 67);
    let unsorted = [&raw[..13], &raw[40..], &raw[13..40]].concat();
    let duplicate = [&raw[..13], &raw[13..40], &raw[13..40]].concat();
    assert!(Declaration::decode(&unsorted, &l).is_err());
    assert!(Declaration::decode(&duplicate, &l).is_err());
    let mut unsorted = declaration.clone();
    unsorted.uses.reverse();
    assert!(unsorted.encode(&l).is_err());
    let mut duplicate = declaration;
    duplicate.uses[1] = duplicate.uses[0].clone();
    assert!(duplicate.encode(&l).is_err());
}

#[test]
fn recipe_children_bounds_unicode16_and_origin_rules() {
    let l = Limits::default();
    let mut r = recipe();
    assert_eq!(r.encode(&l).unwrap().len(), 47);
    for invalid in ["", "e\u{301}", "q\u{897}\u{323}"] {
        r.method = invalid.into();
        assert!(r.encode(&l).is_err());
    }
    for valid in ["é", "q\u{323}\u{897}", "q\u{1acf}\u{323}"] {
        r.method = valid.into();
        let b = r.encode(&l).unwrap();
        assert_eq!(Recipe::decode(&b, &l).unwrap(), r);
    }
    r = recipe();
    let small = Limits {
        text_bytes: 4,
        locator_bytes: 3,
        probes: 1,
        data: 1,
        requests: 1,
        config_bytes: 2,
        settings_bytes: 2,
        ref_bytes: 3,
        ..l
    };
    r.probes = vec![Probe {
        name: "éé".into(),
        config: vec![0, 1],
        result_hash: [1; 32],
    }];
    r.data = vec![DataRef {
        content_hash: [2; 32],
        license: "CC0".into(),
        locator: Some("url".into()),
    }];
    r.settings = vec![0, 1];
    r.contributor = Origin::Model {
        model_id: "mod".into(),
        requests: vec!["req".into()],
    };
    let encoded = r.encode(&small).unwrap();
    assert_eq!(Recipe::decode(&encoded, &small).unwrap(), r);
    for invalid in [
        Recipe {
            method: "ééé".into(),
            ..r.clone()
        },
        Recipe {
            settings: vec![0, 1, 2],
            ..r.clone()
        },
        Recipe {
            probes: vec![r.probes[0].clone(); 2],
            ..r.clone()
        },
        Recipe {
            data: vec![r.data[0].clone(); 2],
            ..r.clone()
        },
        Recipe {
            probes: vec![Probe {
                config: vec![0, 1, 2],
                ..r.probes[0].clone()
            }],
            ..r.clone()
        },
        Recipe {
            data: vec![DataRef {
                locator: Some("long".into()),
                ..r.data[0].clone()
            }],
            ..r.clone()
        },
        Recipe {
            data: vec![DataRef {
                locator: Some("".into()),
                ..r.data[0].clone()
            }],
            ..r.clone()
        },
        Recipe {
            contributor: Origin::Model {
                model_id: "mod".into(),
                requests: vec![],
            },
            ..r.clone()
        },
        Recipe {
            contributor: Origin::Model {
                model_id: "mod".into(),
                requests: vec!["a".into(), "b".into()],
            },
            ..r.clone()
        },
        Recipe {
            contributor: Origin::Model {
                model_id: "mod".into(),
                requests: vec!["".into()],
            },
            ..r.clone()
        },
        Recipe {
            contributor: Origin::Script {
                builder_id: "".into(),
            },
            ..r.clone()
        },
    ] {
        assert!(invalid.encode(&small).is_err(), "{invalid:?}");
        if let Ok(bytes) = invalid.encode(&l) {
            assert!(Recipe::decode(&bytes, &small).is_err());
        }
    }
    assert!(recipe_input_hash(b"abc", &small).is_ok());
    assert!(probe_result_hash(b"abc", &small).is_ok());
    assert!(recipe_input_hash(b"abcd", &small).is_err());
    assert!(probe_result_hash(b"abcd", &small).is_err());
    let capped = Limits {
        recipe_bytes: 1024,
        ..l
    };
    r = recipe();
    r.settings = vec![0; 1024 - 47 - 1]; // settings count grows from one to two bytes
    let exact = r.encode(&capped).unwrap();
    assert_eq!(exact.len(), 1024);
    assert_eq!(Recipe::decode(&exact, &capped).unwrap(), r);
    r.settings.push(0);
    assert!(r.encode(&capped).is_err());
    assert!(Recipe::decode(&r.encode(&l).unwrap(), &capped).is_err());
    // Invalid UTF-8/variant and version on independently generated bytes.
    let mut bad = REF_RECIPE.to_vec();
    bad[3] = 0xff;
    assert!(Recipe::decode(&bad, &l).is_err());
    let mut bad = REF_RECIPE.to_vec();
    bad[0] = 2;
    assert!(Recipe::decode(&bad, &l).is_err());
}

#[test]
fn aggregate_cells_values_rank_and_products_checked_on_both_paths() {
    let l = Limits::default();
    let dst = region(0, &[(0, 2), (0, 2)]);
    let low = low_rank(dst.clone(), 2, vec![ONE; 4], vec![ONE; 4], ONE);
    let exact = payload(Kind::Refine, vec![low.clone()]);
    let capped = Limits {
        cells: 4,
        values: 9,
        rank: 2,
        products: 8,
        operations: 1,
        ..l
    };
    let bytes = exact.encode(&capped).unwrap();
    assert_eq!(EditPayload::decode(&bytes, &capped).unwrap(), exact);
    for limit in [
        Limits { cells: 3, ..capped },
        Limits {
            values: 8,
            ..capped
        },
        Limits { rank: 1, ..capped },
        Limits {
            products: 7,
            ..capped
        },
    ] {
        assert!(exact.encode(&limit).is_err());
        assert!(EditPayload::decode(&bytes, &limit).is_err());
    }
    let twice = payload(
        Kind::Merge,
        vec![
            low,
            low_rank(
                region(0, &[(2, 4), (0, 2)]),
                2,
                vec![ONE; 4],
                vec![ONE; 4],
                ONE,
            ),
        ],
    );
    let bytes = twice.encode(&l).unwrap();
    let aggregate = Limits {
        cells: 8,
        values: 18,
        products: 16,
        operations: 2,
        ..l
    };
    assert!(EditPayload::decode(&bytes, &aggregate).is_ok());
    for limit in [
        Limits {
            cells: 7,
            ..aggregate
        },
        Limits {
            values: 17,
            ..aggregate
        },
        Limits {
            products: 15,
            ..aggregate
        },
        Limits {
            operations: 1,
            ..aggregate
        },
    ] {
        assert!(twice.encode(&limit).is_err());
        assert!(EditPayload::decode(&bytes, &limit).is_err());
    }
    for invalid in [
        low_rank(dst.clone(), 0, vec![], vec![], ONE),
        low_rank(dst.clone(), 2, vec![ONE; 3], vec![ONE; 4], ONE),
        low_rank(dst.clone(), 2, vec![ONE; 4], vec![ONE; 5], ONE),
        low_rank(dst.clone(), 2, vec![0x7fc0_0000; 4], vec![ONE; 4], 0),
        low_rank(dst.clone(), 2, vec![ONE; 4], vec![0x7f80_0000; 4], 0),
        low_rank(dst.clone(), 2, vec![0; 4], vec![0; 4], 0xff80_0000),
        low_rank(region(218, &[(0, 4)]), 2, vec![ONE; 4], vec![ONE; 4], ONE),
        low_rank(
            region(0, &[(0, u32::MAX), (0, u32::MAX), (0, u32::MAX)]),
            1,
            vec![],
            vec![],
            ONE,
        ),
    ] {
        assert!(payload(Kind::Refine, vec![invalid]).encode(&l).is_err());
    }
    assert!(
        payload(
            Kind::Replace,
            vec![Op::Copy {
                src: region(0, &[(0, 1), (0, 4)]),
                dst
            }]
        )
        .encode(&l)
        .is_err()
    );
    assert!(
        payload(
            Kind::Replace,
            vec![Op::Replace {
                dst: region(218, &[(0, 2)]),
                values: vec![ONE]
            }]
        )
        .encode(&l)
        .is_err()
    );
    // The rank/count caps are checked before allocating arrays when decoding.
    let syntactic = payload(
        Kind::Refine,
        vec![low_rank(
            region(0, &[(0, 1), (0, 1)]),
            1,
            vec![ONE],
            vec![ONE],
            ONE,
        )],
    );
    let mut bad = syntactic.encode(&l).unwrap();
    // Op tag at 5, rank-2 Region at 6..32, rank at 32..36, left count at 36.
    assert_eq!(bad[36], 1);
    bad[32..36].copy_from_slice(&0u32.to_le_bytes());
    assert!(EditPayload::decode(&bad, &l).is_err());
    let bytes = syntactic.encode(&l).unwrap();
    let huge = [
        &bytes[..36],
        &VarU64(u64::MAX).encode_to_vec(),
        &bytes[37..],
    ]
    .concat();
    assert!(EditPayload::decode(&huge, &l).is_err());
    let mut bad = bytes.clone();
    bad[37..41].copy_from_slice(&0x7fc0_0000u32.to_le_bytes());
    assert!(EditPayload::decode(&bad, &l).is_err());
}

#[test]
fn declaration_bytes_and_uses_exact_boundary() {
    let l = Limits::default();
    let mut ops = (0..43).map(|id| zero(id, 0, 1)).collect::<Vec<_>>();
    ops.push(Op::Zero {
        target: ZeroTarget::Cells {
            dst: region(43, &[(0, 1), (0, 1)]),
        },
    });
    let exact = payload(Kind::Merge, ops.clone())
        .declaration(HEIGHT, &l)
        .unwrap();
    let capped = Limits {
        declaration_bytes: 1209,
        uses: 44,
        ..l
    };
    let bytes = exact.encode(&capped).unwrap();
    assert_eq!(bytes.len(), 1209);
    assert_eq!(Declaration::decode(&bytes, &capped).unwrap(), exact);
    let one_less = Limits { uses: 43, ..capped };
    assert!(exact.encode(&one_less).is_err());
    assert!(Declaration::decode(&bytes, &one_less).is_err());
    ops.push(zero(44, 0, 1));
    let bigger = payload(Kind::Merge, ops).declaration(HEIGHT, &l).unwrap();
    let cap_only = Limits {
        uses: l.uses,
        ..capped
    };
    assert!(bigger.encode(&cap_only).is_err());
    assert!(Declaration::decode(&bigger.encode(&l).unwrap(), &cap_only).is_err());
}

#[test]
fn registration_framing_leaves_the_destination_check_to_admission() {
    let limits = Limits::default();
    let wire = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut reader = Reader::new(&wire);
    let declaration = Declaration::decode_registration_from(&mut reader, &limits).unwrap();
    assert_eq!(reader.remaining(), 0);
    assert!(matches!(
        declaration.decode(&limits),
        Err(Error::Invalid("declaration has no destination"))
    ));
    assert!(matches!(
        Declaration::decode(&wire, &limits),
        Err(Error::Invalid("declaration has no destination"))
    ));
}

#[test]
fn structural_wire_tags_and_order_are_ready_for_e02() {
    let l = Limits::default();
    let variants = [
        (
            Op::Zero {
                target: ZeroTarget::Release {
                    layer: LayerRef::Mtp,
                    slot: 99,
                },
            },
            Change::Release {
                layer: LayerRef::Mtp,
                slot: 99,
            },
            3,
            0,
            Kind::Prune,
            false,
        ),
        (
            Op::Allocate {
                layer: LayerRef::Main(4),
                slot: 7,
            },
            Change::Allocate {
                layer: LayerRef::Main(4),
                slot: 7,
            },
            4,
            1,
            Kind::Add,
            true,
        ),
        (
            Op::Widen {
                layer: LayerRef::Mtp,
                new_intermediate: 32,
            },
            Change::Widen {
                layer: LayerRef::Mtp,
                new_intermediate: 32,
            },
            5,
            2,
            Kind::Add,
            true,
        ),
        (Op::AddLayer, Change::AddLayer, 6, 3, Kind::Add, true),
        (
            Op::Enable {
                layer: LayerRef::Main(2),
                slot: 8,
            },
            Change::Enable {
                layer: LayerRef::Main(2),
                slot: 8,
            },
            7,
            4,
            Kind::Add,
            false,
        ),
        (
            Op::ClearBypass { index: 9 },
            Change::ClearBypass { index: 9 },
            8,
            5,
            Kind::Add,
            false,
        ),
    ];
    for (op, change, op_tag, change_tag, kind, requires_write) in variants {
        let mut ops = vec![op.clone()];
        if requires_write {
            ops.push(zero(218, 0, 1));
        }
        let edit = payload(kind, ops);
        let bytes = edit.encode(&l).unwrap();
        assert_eq!(bytes[5], op_tag);
        assert_eq!(EditPayload::decode(&bytes, &l).unwrap(), edit);
        let d = edit.declaration(HEIGHT, &l).unwrap();
        assert_eq!(d.changes, [change]);
        assert_eq!(d.layout_version, HEIGHT);
        assert_eq!(d.uses.len(), usize::from(requires_write));
        let bytes = d.encode(&l).unwrap();
        assert_eq!(bytes[11..13], [1, change_tag]);
        assert_eq!(Declaration::decode(&bytes, &l).unwrap(), d);
        if requires_write {
            assert!(payload(kind, vec![op.clone()]).encode(&l).is_err());
            assert!(edit.check_kind(false, false, 100, 101).is_err());
            assert!(edit.check_kind(true, false, 100, 101).is_ok());
        }
        if kind == Kind::Prune {
            assert!(edit.check_kind(false, false, 100, 100).is_err());
            assert!(edit.check_kind(false, false, 100, 99).is_ok());
        }
        assert!(
            payload(Kind::Merge, vec![zero(218, 0, 1), op.clone()])
                .encode(&l)
                .is_err()
        );
        let op_kind = if matches!(kind, Kind::Prune) {
            Kind::Prune
        } else {
            Kind::Merge
        };
        let batch = payload(
            op_kind,
            vec![op.clone(), op, zero(218, 0, 1), zero(218, 1, 2)],
        );
        let wire = batch.encode(&l).unwrap();
        assert_eq!(EditPayload::decode(&wire, &l).unwrap(), batch);
        assert_eq!(
            batch.declaration(HEIGHT, &l).unwrap().changes,
            [change, change]
        );
    }
}

#[test]
fn grow_wire_axes_and_optional_layer_are_canonical() {
    let limits = Limits::default();
    for (axis, layer, to, suffix) in [
        (GrowthAxis::Residual, None, 768, &[0, 0, 0, 3, 0, 0][..]),
        (
            GrowthAxis::KdaChannels,
            Some(LayerRef::Main(4)),
            128,
            &[3, 1, 0, 4, 0, 0, 0, 128, 0, 0, 0],
        ),
        (
            GrowthAxis::IndexChannels,
            Some(LayerRef::Mtp),
            128,
            &[10, 1, 1, 128, 0, 0, 0],
        ),
    ] {
        let op = Op::Grow { axis, layer, to };
        let edit = payload(Kind::Add, vec![op.clone(), zero(1, 0, 1)]);
        let wire = edit.encode(&limits).unwrap();
        assert_eq!(wire[5], 9);
        assert_eq!(&wire[6..6 + suffix.len()], suffix);
        assert_eq!(EditPayload::decode(&wire, &limits).unwrap(), edit);
        let declaration = edit.declaration(HEIGHT, &limits).unwrap();
        let declared = declaration.encode(&limits).unwrap();
        assert_eq!(declared[12], 6);
        assert_eq!(&declared[13..13 + suffix.len()], suffix);
        assert_eq!(
            Declaration::decode(&declared, &limits).unwrap(),
            declaration
        );
        assert!(payload(Kind::Add, vec![op]).encode(&limits).is_err());
        for (offset, bad) in [(6, 11), (7, 2)] {
            let mut invalid = wire.clone();
            invalid[offset] = bad;
            assert!(EditPayload::decode(&invalid, &limits).is_err());
        }
    }
    for (axis, layer) in [
        (GrowthAxis::Residual, Some(LayerRef::Mtp)),
        (GrowthAxis::BlockWidth, None),
        (GrowthAxis::QueryRank, Some(LayerRef::Main(4))),
        (GrowthAxis::KdaHeads, Some(LayerRef::Mtp)),
    ] {
        let edit = payload(
            Kind::Add,
            vec![
                Op::Grow {
                    axis,
                    layer,
                    to: 768,
                },
                zero(1, 0, 1),
            ],
        );
        assert!(edit.encode(&limits).is_err());
    }
}

#[test]
fn one_cell_and_wide_region_streaming() {
    let limits = Limits::production();
    let edit = payload(
        Kind::Replace,
        vec![Op::Replace {
            dst: Region {
                tensor_id: u64::from(u32::MAX) + 77,
                slot: None,
                axes: vec![Span { lo: 0, hi: 1 }],
            },
            values: vec![ONE],
        }],
    );
    let raw = edit.encode(&limits).unwrap();
    assert_eq!(raw.len(), 76);
    assert_eq!(edit.usage(&limits).unwrap().bytes, 76);
    let mut streamed = Vec::new();
    edit.write(&mut streamed, &limits).unwrap();
    assert_eq!(streamed, raw);
    assert_eq!(
        EditPayload::read_sized(raw.as_slice(), 76, &limits).unwrap(),
        edit
    );
    assert!(EditPayload::read_sized(raw.as_slice(), 75, &limits).is_err());
    let declaration = edit.declaration(7, &limits).unwrap();
    assert_eq!(declaration.layout_version, 7);
    let wide = limits.scale_resources(u64::MAX);
    assert_eq!(wide.rank, u128::MAX);
    assert_eq!(wide.payload_bytes, u128::MAX);
    assert_eq!(wide.recipe_bytes, limits.recipe_bytes);
    assert!(wide.validate().is_ok());
}

#[test]
fn registration_frames_raw_fields_before_semantic_validation() {
    fn declaration(change: &[u8], mode: u8, lo: u32, hi: u32) -> Vec<u8> {
        let mut wire = vec![2, 0, 0];
        wire.extend(HEIGHT.to_le_bytes());
        wire.push(u8::from(!change.is_empty()));
        wire.extend(change);
        wire.extend([1, mode]);
        wire.extend(218u64.to_le_bytes());
        wire.extend([0, 1]);
        wire.extend(lo.to_le_bytes());
        wire.extend(hi.to_le_bytes());
        wire.extend(HEIGHT.to_le_bytes());
        wire
    }

    let limits = Limits::default();
    for wire in [
        declaration(&[], 2, 0, 1),
        declaration(&[6, 11, 0, 0, 3, 0, 0], 1, 0, 1),
        declaration(&[6, 0, 1, 0, 0, 0, 0, 0, 0, 3, 0, 0], 1, 0, 1),
        declaration(&[], 1, 1, 1),
        declaration(&[], 1, 2, 1),
    ] {
        let following = [wire.as_slice(), b"following"].concat();
        let mut reader = Reader::new(&following);
        assert!(Declaration::decode_registration_from(&mut reader, &limits).is_ok());
        assert_eq!(reader.remaining_bytes(), b"following");
        assert!(Declaration::decode(&wire, &limits).is_err());
    }
    for wire in [declaration(&[7], 1, 0, 1), declaration(&[6, 0, 2], 1, 0, 1)] {
        let mut reader = Reader::new(&wire);
        assert!(Declaration::decode_registration_from(&mut reader, &limits).is_err());
    }
}

#[test]
fn registration_frames_derived_operation_excess() {
    let limits = Limits {
        operations: 2,
        ..Limits::default()
    };
    let mut wire = vec![2, 0, 0];
    wire.extend(HEIGHT.to_le_bytes());
    wire.extend([0, 3]);
    for lo in 0u32..3 {
        wire.push(1);
        wire.extend(218u64.to_le_bytes());
        wire.extend([0, 1]);
        wire.extend(lo.to_le_bytes());
        wire.extend((lo + 1).to_le_bytes());
        wire.extend(HEIGHT.to_le_bytes());
    }
    let framed = Declaration::decode_registration_from(&mut Reader::new(&wire), &limits).unwrap();
    assert_eq!(framed.uses.len(), 3);
    assert_eq!(framed.uses.as_bytes(), &wire[12..]);
    assert!(matches!(
        framed.decode(&limits),
        Err(Error::Limit("declared operations"))
    ));
}
