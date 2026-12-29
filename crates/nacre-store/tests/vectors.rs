use nacre_model::{AttentionShape, Config, ExpertSlot, FeedForward, Profile};
use nacre_store::*;

fn hex(hash: Hash) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}
fn release(manifest: &Manifest, height: u64) -> Release {
    Release {
        network: nacre_codec::Network::Devnet,
        fork: 0,
        block_id: [height as u8; 32],
        point: Point {
            height,
            model: manifest.model_hash(),
        },
    }
}
fn region(manifest: &Manifest, name: &str, slot: Option<u32>, ranges: &[(u32, u32)]) -> Region {
    Region {
        tensor_id: manifest
            .tensors()
            .iter()
            .position(|t| t.name() == name)
            .unwrap() as u64,
        slot,
        axes: ranges.iter().map(|&(lo, hi)| Span { lo, hi }).collect(),
    }
}

#[test]
fn release_and_patch_network_bounds_match_python() {
    let manifest = Manifest::genesis(Profile::NacreTiny).unwrap();
    let point = Point {
        height: 0,
        model: manifest.model_hash(),
    };
    // Python nacre_ref.model.Model.release and Model.patch at fork zero.
    for (network, release_id, patch_id) in [
        (
            1,
            "f3217bc80819a57003000a86cf908d3ce3e54c819dc56425ea969c1b9bfad2d2",
            "e69b403b5118d69e5178401381112a4b8cc1e3b488509b96d5765174745b2207",
        ),
        (
            4,
            "a7f1813a8c4cf5f61106b3f554ff6e7716faf90677f2f35aef61efc6cb8db28a",
            "d6b0a0eeda8bdbe71d18363915492341a26fb5235f28454dc28a057b78acda0b",
        ),
        (
            u32::MAX,
            "8e0c3ca562749c9a40fc242654812bdac921cc11608e697ff2138db5a514c3ff",
            "23c8b79326f15d501e18df51d9c21269b271a1ff198bd65ec66bd84b2dbbd63c",
        ),
    ] {
        let source = Release::new(network, 0, [7; 32], point).unwrap();
        let target = Release::new(network, 0, [8; 32], point).unwrap();
        assert_eq!(hex(source.id()), release_id);
        let patch = Patch::build(source, target, &manifest, manifest.clone()).unwrap();
        assert_eq!(hex(patch.id()), patch_id);
        assert_eq!(Patch::decode(&patch.encode().unwrap()).unwrap(), patch);
    }
}

#[test]
fn zero_and_genesis_vectors() {
    for (n, expected) in [
        (
            1,
            "de7bd180117e30d09dfb397be9d1db715987138562af62b86cc7ae1a5354be07",
        ),
        (
            16,
            "48a86ffb46c8a1f1ddaef6e16c85444f41a1fcfecc2085f3aa90c2a8166633d5",
        ),
        (
            65536,
            "5789199d558fb37576dac60ea77235fcbadcefa21482fa5ad4b08bbbfb7ba543",
        ),
    ] {
        assert_eq!(hex(zero_hash(n).unwrap()), expected);
        assert_eq!(chunk_hash(&vec![0; n * 4]).unwrap(), zero_hash(n).unwrap());
    }
    for (profile, expected, stats, prefix) in [
        (
            Profile::Nacre,
            "046941bc39e76d61c1ea2879d6c0afa04a71a82d04b19db05e50c30b384aede0",
            ManifestStats {
                parameters: 549913472,
                tensors: 1810,
                chunk_references: 8666,
                encoded_bytes: 366742,
            },
            &[2, 0, 0, 0, 0, 2, 0, 0, 16][..],
        ),
        (
            Profile::NacreTiny,
            "9e757cede46685c8a001911521088b92a4fddf5a99317fe211e17372ff5fa17f",
            ManifestStats {
                parameters: 5020566,
                tensors: 281,
                chunk_references: 355,
                encoded_bytes: 24202,
            },
            &[1, 0, 1, 0, 4][..],
        ),
    ] {
        let manifest = Manifest::genesis(profile).unwrap();
        assert_eq!(manifest.stats(), stats);
        let bytes = manifest.encode().unwrap();
        assert!(bytes.starts_with(prefix));
        assert_eq!(bytes.len() as u128, stats.encoded_bytes);
        assert_eq!(hex(manifest.model_hash()), expected);
        assert_eq!(
            manifest.model_hash(),
            nacre_codec::h(nacre_codec::HashContext::Manifest, &bytes)
        );
        assert_eq!(Manifest::decode(&bytes).unwrap(), manifest);
        if profile == Profile::Nacre {
            for name in ["embed_tokens.weight", "lm_head.weight"] {
                let t = manifest.tensor(name).unwrap();
                assert_eq!(t.chunks().len(), 1210);
                assert!(
                    t.chunks()
                        .iter()
                        .all(|d| *d == zero_hash(CHUNK_ELEMENTS).unwrap())
                );
            }
        }
    }
}
fn scale(h: usize, n: usize, d: usize, f: usize, e: u32) -> Config {
    let (linear, sparse) = if h == 1024 {
        (
            AttentionShape::Linear { b: 16, c: 64 },
            AttentionShape::Sparse {
                a: 8,
                u: 192,
                w: 192,
                q: 384,
                k: 256,
                j: 6,
                i: 128,
            },
        )
    } else {
        (
            AttentionShape::Linear { b: 32, c: 128 },
            AttentionShape::Sparse {
                a: 16,
                u: 256,
                w: 256,
                q: 768,
                k: 512,
                j: 8,
                i: 128,
            },
        )
    };
    let mut config = Config::nacre();
    config.h = h;
    config.layers = (0..n).map(|i| config.initial_layer(i)).collect();
    config.n = n;
    config.mtp.h = h;
    for layer in config.layers.iter_mut().chain([&mut config.mtp]) {
        layer.shape = match layer.shape {
            AttentionShape::Linear { .. } => linear,
            AttentionShape::Sparse { .. } => sparse,
        };
        match &mut layer.feed_forward {
            FeedForward::Dense { width } => *width = d,
            FeedForward::Moe { width, slots } => {
                *width = f;
                *slots = (0..e).map(|id| ExpertSlot { id, enabled: true }).collect();
            }
        }
    }
    config
}

fn uniform_slots(e: u32) -> Config {
    scale(2048, 45, 6144, 896, e)
}

#[test]
fn growth_sizes() {
    let mut mixed = Config::nacre();
    mixed.h = 768;
    assert_eq!(
        Manifest::layout_stats(&mixed).unwrap(),
        ManifestStats {
            parameters: 629212288,
            tensors: 1810,
            chunk_references: 9876,
            encoded_bytes: 405462
        },
    );
    assert_eq!(
        Manifest::layout_stats(&scale(1024, 24, 3072, 640, 32)).unwrap(),
        ManifestStats {
            parameters: 1890409456,
            tensors: 2800,
            chunk_references: 29214,
            encoded_bytes: 1074428
        },
    );
    for (e, parameters, tensors, chunk_references, encoded_bytes) in [
        (32, 10022888478, 5399, 153498, 5183300),
        (273, 67092685977, 36488, 1024334, 34710731),
        (834, 199939807956, 108857, 3051440, 103464170),
        (4213, 1000100993637, 544748, 15260903, 517987839),
    ] {
        assert_eq!(
            Manifest::layout_stats(&uniform_slots(e)).unwrap(),
            ManifestStats {
                parameters,
                tensors,
                chunk_references,
                encoded_bytes
            }
        );
    }
}

#[test]
fn inverse_coordinates_and_physical_order() {
    for name in ["embed_tokens.weight", "lm_head.weight"] {
        let g = Geometry::new(Profile::Nacre, name, &[154880, 512]).unwrap();
        for (row, col, j, offset) in [
            (31, 0, 0, 7936),
            (32, 0, 0, 8192),
            (255, 255, 0, 65535),
            (255, 256, 605, 65280),
            (256, 0, 1, 0),
            (256, 256, 606, 0),
            (154879, 511, 1209, 65535),
        ] {
            let index = g.logical_index(&[row, col]).unwrap();
            assert_eq!(g.locate(index).unwrap(), (j, offset));
            assert_eq!(g.logical(j, offset).unwrap(), index);
            assert_eq!(g.coordinates(index).unwrap(), [row, col]);
        }
        for j in 0..g.chunk_count() {
            for offset in [0, 1, 255, 256, 257, 65279, 65280, 65535] {
                assert_eq!(
                    g.locate(g.logical(j, offset).unwrap()).unwrap(),
                    (j, offset)
                );
            }
        }
        assert!(g.locate(g.elements()).is_err());
        assert!(g.logical(g.chunk_count(), 0).is_err());
        assert!(g.logical(0, 65536).is_err());
        assert!(Geometry::new(Profile::Nacre, name, &[512, 2048]).is_err());
        let tiny = Geometry::new(Profile::NacreTiny, name, &[154880, 16]).unwrap();
        assert!(!tiny.is_tiled());
        assert_eq!(tiny.locate(65536).unwrap(), (1, 0));
    }
    for profile in [Profile::Nacre, Profile::NacreTiny] {
        for shape in [&[65537][..], &[1366, 48], &[16385, 1, 4], &[65536], &[1]] {
            let g = Geometry::new(profile, "ordinary", shape).unwrap();
            for j in 0..g.chunk_count() {
                for offset in [0, g.chunk_elements(j).unwrap() - 1] {
                    let index = g.logical(j, offset).unwrap();
                    assert_eq!(g.locate(index).unwrap(), (j, offset));
                    assert_eq!(
                        g.logical_index(&g.coordinates(index).unwrap()).unwrap(),
                        index
                    );
                }
            }
            assert!(
                g.logical(
                    g.chunk_count() - 1,
                    g.chunk_elements(g.chunk_count() - 1).unwrap()
                )
                .is_err()
            );
        }
    }
    // Two bands of nonuniform data, including signed zeros and subnormals.
    let g = Geometry::tiled_bands(2).unwrap();
    let original = (0..g.elements() as u32)
        .map(|i| f32::from_bits(if i % 23 == 0 { 0x80000000 } else { i }))
        .collect::<Vec<_>>();
    let mut restored = vec![0.0; original.len()];
    for j in 0..g.chunk_count() {
        let bytes = g.gather(j, &original).unwrap();
        for (offset, word) in bytes.as_chunks::<4>().0.iter().enumerate() {
            let index = (j / 8 * 256 + offset / 256) * 2048 + j % 8 * 256 + offset % 256;
            assert_eq!(*word, original[index].to_bits().to_le_bytes());
        }
        g.scatter(j, &bytes, &mut restored).unwrap();
    }
    assert!(
        original
            .iter()
            .zip(restored)
            .all(|(a, b)| a.to_bits() == b.to_bits())
    );
}

fn tiny_fixture() -> (Manifest, Manifest) {
    let genesis = Manifest::genesis(Profile::NacreTiny).unwrap();
    let mut ordinal = 0;
    let mut previous = String::new();
    let target = Manifest::build(Config::nacre_tiny(), |spec, g, j| {
        if previous != spec.name {
            if !previous.is_empty() {
                ordinal += 1;
            }
            previous = spec.name.clone();
        }
        let n = g.chunk_elements(j)?;
        if j == 0 && [0, 218, 219].contains(&ordinal) {
            let mut field = vec![0; n * 4];
            field[..4].copy_from_slice(&1f32.to_le_bytes());
            chunk_hash(&field)
        } else {
            zero_hash(n)
        }
    })
    .unwrap();
    (genesis, target)
}
#[test]
fn tiny_patch_and_budget_vector() {
    let (a, b) = tiny_fixture();
    let changed = a
        .tensors()
        .iter()
        .zip(b.tensors())
        .enumerate()
        .flat_map(|(i, (a, b))| {
            a.chunks()
                .iter()
                .zip(b.chunks())
                .enumerate()
                .filter_map(move |(j, (x, y))| (x != y).then_some((i, j, hex(*y))))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        changed,
        vec![
            (
                0,
                0,
                "c3a27df89e887998e73946aeea6d01236bab72e547e2c5bacfe2bd581988d69a".into()
            ),
            (
                218,
                0,
                "fe5c39b5b49c2addf66080dcec0e59a082418945928ba9abf0cc651314332a8f".into()
            ),
            (
                219,
                0,
                "c3a27df89e887998e73946aeea6d01236bab72e547e2c5bacfe2bd581988d69a".into()
            )
        ]
    );
    assert_eq!(b.stats().encoded_bytes, 24202);
    assert_eq!(
        hex(b.model_hash()),
        "8fdf0cdc1fe71b4a66ce2941d45db5f23c9cfd0b776fbb6515b951fa7bee753a"
    );
    let patch = Patch::build(release(&a, 0), release(&b, 1), &a, b.clone()).unwrap();
    assert_eq!(patch.missing().len(), 2);
    assert_eq!(patch.raw_bytes(), 262208);
    assert_eq!(hex(patch.missing()[0]), changed[0].2);
    assert_eq!(hex(patch.missing()[1]), changed[1].2);
    let bytes = patch.encode().unwrap();
    assert_eq!(bytes.len() as u128, patch.index_bytes());
    assert_eq!(
        patch.id(),
        nacre_codec::h(nacre_codec::HashContext::Patch, &bytes)
    );
    assert_eq!(Patch::decode(&bytes).unwrap(), patch);
    patch
        .verify(&a, |s, t| {
            assert_eq!(s.point.height, 0);
            assert_eq!(t.point.height, 1);
            Ok(())
        })
        .unwrap();
    assert!(
        patch
            .verify(&a, |_, _| Err(Error::Invalid("branch")))
            .is_err()
    );
    let reverse = Patch::build(release(&b, 1), release(&a, 0), &b, a.clone()).unwrap();
    assert_eq!(reverse.raw_bytes(), 0);
    assert!(reverse.missing().is_empty());
    assert_eq!(
        Release::decode(&patch.target().encode()).unwrap(),
        *patch.target()
    );
    assert_eq!(
        patch.target().id(),
        nacre_codec::h(nacre_codec::HashContext::Release, &patch.target().encode())
    );
    let dest = [
        region(&b, "embed_tokens.weight", None, &[(0, 1), (0, 1)]),
        region(&b, "norm.weight", None, &[(0, 1)]),
        region(&b, "lm_head.weight", None, &[(0, 1), (0, 1)]),
    ];
    let plan = ChargePlan::preflight(&a, &a, &dest, &[], BudgetLimits::default()).unwrap();
    assert_eq!(
        plan.verify(&a, &a, &b).unwrap(),
        Charge {
            destinations: 3,
            sources: 0,
            config: 0,
            bytes: 1048704
        }
    );
    let migration = ChargePlan::preflight_migration(&a, &b, BudgetLimits::default()).unwrap();
    assert_eq!(migration.verify(&a, &b, &b).unwrap(), plan.charge());
    let partial = ChargePlan::preflight(&a, &a, &dest[..2], &[], BudgetLimits::default()).unwrap();
    assert!(partial.verify(&a, &a, &b).is_err());
}

#[test]
fn large_region_charges() {
    let model = Manifest::genesis(Profile::Nacre).unwrap();
    let columns = [
        region(
            &model,
            "embed_tokens.weight",
            None,
            &[(0, 154880), (257, 258)],
        ),
        region(&model, "lm_head.weight", None, &[(0, 154880), (257, 258)]),
    ];
    for col in &columns {
        let f = col.footprint(&model, 4096).unwrap();
        assert_eq!(f.len(), 605);
        assert_eq!(f[&605].len(), 256);
        assert_eq!(f[&605][0], 4..8);
        assert_eq!(f[&605][255], (255 * 256 + 1) * 4..(255 * 256 + 2) * 4);
        assert!(col.footprint(&model, 604).is_err());
    }
    let row = region(&model, "embed_tokens.weight", None, &[(255, 256), (0, 512)]);
    assert_eq!(row.footprint(&model, 4096).unwrap().len(), 2);
    let plan =
        ChargePlan::preflight(&model, &model, &columns, &[], BudgetLimits::default()).unwrap();
    assert_eq!(
        plan.charge(),
        Charge {
            destinations: 1210,
            sources: 0,
            config: 0,
            bytes: 605 * 1024 * 1024
        }
    );
    let mut dest = columns.to_vec();
    dest.push(region(&model, "norm.weight", None, &[(0, 512)]));
    let both =
        ChargePlan::preflight(&model, &model, &dest, &columns, BudgetLimits::default()).unwrap();
    assert_eq!(
        both.charge(),
        Charge {
            destinations: 1211,
            sources: 1210,
            config: 0,
            bytes: 605 * 1024 * 1024 + 1210 * 262144 + 4096
        }
    );
    let mut cumulative = both.charge();
    assert!(
        cumulative
            .accumulate(
                both.charge(),
                BudgetLimits {
                    positions: 4096,
                    ..BudgetLimits::default()
                }
            )
            .is_err()
    );
    assert_eq!(cumulative, both.charge());
}

#[test]
fn structural_charge_vectors() {
    let a = Manifest::genesis(Profile::Nacre).unwrap();
    let limits = BudgetLimits::default();
    let check = |config: Config, expected| {
        let b = Manifest::zero(config).unwrap();
        let plan = ChargePlan::preflight(&a, &b, &[], &[], limits).unwrap();
        assert_eq!(plan.charge().positions().unwrap(), expected);
    };
    let mut config = a.config().clone();
    let FeedForward::Moe { slots, .. } = &mut config.layers[3].feed_forward else {
        panic!()
    };
    slots.push(ExpertSlot {
        id: 32,
        enabled: false,
    });
    check(config, 15);
    let mut config = a.config().clone();
    let FeedForward::Moe { slots, .. } = &mut config.layers[3].feed_forward else {
        panic!()
    };
    slots.pop();
    check(config, 15);
    let mut config = a.config().clone();
    let FeedForward::Moe { slots, .. } = &mut config.layers[3].feed_forward else {
        panic!()
    };
    slots[0].enabled = false;
    check(config, 1);
    let mut config = a.config().clone();
    let FeedForward::Moe { width, .. } = &mut config.layers[3].feed_forward else {
        panic!()
    };
    *width += 16;
    check(config, 496);
    let mut config = a.config().clone();
    let FeedForward::Dense { width } = &mut config.layers[0].feed_forward else {
        panic!()
    };
    *width += 16;
    check(config, 40);
    let mut config = a.config().clone();
    let mut layer = config.layers[4].clone();
    layer.bypass = true;
    config.layers.push(layer);
    config.n += 1;
    check(config, 434);
    let config = uniform_slots(273);
    let a = Manifest::zero(config.clone()).unwrap();
    let mut config = config;
    let FeedForward::Moe { width, .. } = &mut config.layers[3].feed_forward else {
        panic!()
    };
    *width += 16;
    let b = Manifest::zero(config).unwrap();
    assert!(
        ChargePlan::preflight(
            &a,
            &b,
            &[],
            &[],
            BudgetLimits {
                positions: 4096,
                ..limits
            }
        )
        .is_err()
    );
    assert_eq!(
        ChargePlan::preflight(
            &a,
            &b,
            &[],
            &[],
            BudgetLimits {
                positions: 65536,
                bytes: u128::MAX
            }
        )
        .unwrap()
        .charge()
        .positions()
        .unwrap(),
        23839
    );
}

#[test]
fn structural_cells_and_storage_charges_are_independent() {
    let before = Manifest::genesis(Profile::Nacre).unwrap();
    let check = |old: &Manifest, change, cells, positions| {
        let structure = StructuralPlan::preflight(old, change, cells).unwrap();
        assert_eq!(structure.cells(), cells);
        assert_eq!(
            StructuralPlan::preflight(old, change, cells + 1)
                .unwrap()
                .cells(),
            cells
        );
        if cells != 0 {
            assert!(matches!(
                StructuralPlan::preflight(old, change, cells - 1),
                Err(Error::Limit("structural cells"))
            ));
        }
        let wide = BudgetLimits {
            positions: 65536,
            bytes: u128::MAX,
        };
        let charge =
            ChargePlan::preflight_edit(old, structure.layout(), Some(change), &[], &[], wide)
                .unwrap()
                .charge();
        assert_eq!(charge.positions().unwrap(), positions);
        assert_eq!(charge.config, 1);
        let exact = BudgetLimits {
            positions,
            bytes: charge.bytes,
        };
        for limits in [
            exact,
            BudgetLimits {
                positions: positions + 1,
                bytes: charge.bytes + 1,
            },
        ] {
            assert_eq!(ChargePlan::preflight_edit(
                old, structure.layout(), Some(change), &[], &[], limits,
            ).unwrap().charge(), charge);
        }
        assert!(
            ChargePlan::preflight_edit(
                old,
                structure.layout(),
                Some(change),
                &[],
                &[],
                BudgetLimits {
                    positions: positions - 1,
                    ..exact
                },
            )
            .is_err()
        );
        if charge.bytes > 0 {
            assert!(
                ChargePlan::preflight_edit(
                    old,
                    structure.layout(),
                    Some(change),
                    &[],
                    &[],
                    BudgetLimits {
                        bytes: charge.bytes - 1,
                        ..exact
                    },
                )
                .is_err()
            );
        }
        charge
    };
    let layer = Block::Main(3);
    let expert_cells = 3 * 512 * 512 + 513;
    check(
        &before,
        StructuralChange::Allocate(layer, 32),
        expert_cells,
        15,
    );
    check(
        &before,
        StructuralChange::Release(layer, 31),
        expert_cells,
        15,
    );
    // Removing the first slot shifts all 31 surviving packed router rows
    // and biases, but the expert matrices retain their logical addresses.
    check(
        &before,
        StructuralChange::Release(layer, 0),
        expert_cells + 2 * 31 * 513,
        15,
    );
    let widen = 3 * 512 * 16 + 2 * (512 - 1) * 512;
    check(
        &before,
        StructuralChange::Widen(layer, 528),
        33 * widen,
        496,
    );
    check(
        &before,
        StructuralChange::Widen(Block::Main(0), 1552),
        3 * 512 * 16 + 2 * (512 - 1) * 1536,
        40,
    );
    let appended = check(&before, StructuralChange::AddLayer, 27_258_526, 434);
    assert_eq!(appended.bytes, 4 * 27_258_526);

    let mut config = before.config().clone();
    let FeedForward::Moe { slots, .. } = &mut config.layers[3].feed_forward else {
        panic!()
    };
    slots[0].enabled = false;
    let disabled = Manifest::zero(config.clone()).unwrap();
    assert_eq!(
        check(&disabled, StructuralChange::Enable(layer, 0), 0, 1).bytes,
        0
    );

    let larger = Manifest::zero(uniform_slots(273)).unwrap();
    let widen = 3 * 2048 * 16 + 2 * (2048 - 1) * 896;
    let charge = check(
        &larger,
        StructuralChange::Widen(layer, 912),
        274 * widen,
        23839,
    );
    let structure =
        StructuralPlan::preflight(&larger, StructuralChange::Widen(layer, 912), 274 * widen)
            .unwrap();
    assert!(
        ChargePlan::preflight_edit(
            &larger,
            structure.layout(),
            Some(StructuralChange::Widen(layer, 912)),
            &[],
            &[],
            BudgetLimits {
                positions: 4096,
                bytes: charge.bytes
            },
        )
        .is_err()
    );
}

#[test]
fn format_two_patch_and_historical_reverse_keep_distinct_tile_orders() {
    let start = Manifest::genesis(Profile::Nacre).unwrap();
    let historical = Manifest::zero(Config::nacre_historical()).unwrap();
    let bytes = historical.encode().unwrap();
    assert_eq!(&bytes[..5], &[1, 0, 0, 0, 45]);
    assert_eq!(
        hex(historical.model_hash()),
        "5e5c2a21e2efb79821f5d8e29f68338aaab8993fb67d759c2ed32c0faf5e6b3b"
    );
    assert!(Manifest::decode(&bytes).is_err());
    assert_eq!(
        Manifest::read_historical(bytes.as_slice()).unwrap(),
        historical
    );
    assert!(Manifest::read_historical(start.encode().unwrap().as_slice()).is_err());
    let old = historical.tensor("lm_head.weight").unwrap().geometry();
    let new = start.tensor("lm_head.weight").unwrap().geometry();
    for (geometry, j) in [(old, 1), (new, 605)] {
        let index = geometry.logical_index(&[255, 256]).unwrap();
        assert_eq!(geometry.locate(index).unwrap(), (j, 65280));
        assert_eq!(geometry.logical(j, 65280).unwrap(), index);
    }
    let before = release(&historical, 0);
    let after = release(&start, 1);
    let forward = Patch::build(before, after, &historical, start.clone()).unwrap();
    let reverse = Patch::build(after, before, &start, historical.clone()).unwrap();
    for (patch, format) in [(&forward, 2), (&reverse, 1)] {
        assert_eq!(&patch.encode().unwrap()[..2], &[format, 0]);
        assert_eq!(patch.source().encode()[..2], [1, 0]);
        assert_eq!(patch.target().encode()[..2], [1, 0]);
    }
    let mut invalid = forward.encode().unwrap();
    invalid[0] = 1;
    assert!(Patch::decode(&invalid).is_err());
    assert_eq!(Patch::decode(&forward.encode().unwrap()).unwrap(), forward);
    assert!(Patch::decode(&reverse.encode().unwrap()).is_err());
    assert_eq!(
        Patch::read_historical(reverse.encode().unwrap().as_slice()).unwrap(),
        reverse
    );
}

#[test]
fn production_witness_patch_matches_spec() {
    let genesis = Manifest::genesis(Profile::Nacre).unwrap();
    let names = ["embed_tokens.weight", "norm.weight", "lm_head.weight"];
    assert_eq!(
        names.map(|name| genesis
            .tensors()
            .iter()
            .position(|t| t.name() == name)
            .unwrap()),
        [0, 1687, 1688]
    );
    let target = Manifest::build(genesis.config().clone(), |spec, geometry, j| {
        let elements = geometry.chunk_elements(j)?;
        if j != 0 || !names.contains(&spec.name.as_str()) {
            return zero_hash(elements);
        }
        let mut bytes = vec![0; elements * 4];
        bytes[..4].copy_from_slice(&1f32.to_le_bytes());
        chunk_hash(&bytes)
    })
    .unwrap();
    assert_eq!(
        hex(target.model_hash()),
        "60b8000e51fcc6dfbbca50640eb838e757f2e0d8e31d1bc6d8c497fdd5f0c092"
    );
    let patch = Patch::build(
        release(&genesis, 0),
        release(&target, 1),
        &genesis,
        target.clone(),
    )
    .unwrap();
    assert_eq!(patch.raw_bytes(), 264192);
    assert_eq!(patch.missing().len(), 2);
    assert_eq!(
        hex(target.tensor("norm.weight").unwrap().chunks()[0]),
        "41532410bc999c81a08230425558e8439a6730438e9554e0b5687d6a4c5ef508"
    );
    let shape = [(0, 1), (0, 1)];
    let dest = [
        region(&target, names[0], None, &shape),
        region(&target, names[1], None, &shape[..1]),
        region(&target, names[2], None, &shape),
    ];
    let charge = ChargePlan::preflight_edit(
        &genesis,
        &genesis,
        None,
        &dest,
        &[],
        BudgetLimits::default(),
    )
    .unwrap()
    .verify(&genesis, &genesis, &target)
    .unwrap();
    assert_eq!(charge.positions().unwrap(), 3);
    assert_eq!(charge.bytes, 1_052_672);
}

#[test]
fn format_two_reshape_charge_vectors_and_old_tile_proof() {
    let parent = Manifest::genesis(Profile::Nacre).unwrap();
    let global = StructuralChange::Grow(GrowthAxis::Residual, None, 768);
    let limits = BudgetLimits::default();
    let grow = |base: &Manifest, change| {
        let plan = StructuralPlan::preflight(base, change, u128::MAX).unwrap();
        let checked =
            ChargePlan::preflight_edit(base, plan.layout(), Some(change), &[], &[], limits)
                .unwrap();
        let result = Manifest::zero(plan.layout().config().clone()).unwrap();
        let charge = checked.verify(base, &result, &result).unwrap();
        (result, plan.cells(), charge)
    };
    let (grown, cells, charge) = grow(&parent, global);
    assert_eq!(cells, 79_298_816);
    assert_eq!(charge.positions().unwrap(), 1212);
    assert_eq!(charge.bytes, 317_199_360);
    for (owner, positions, bytes) in [
        (Block::Main(4), 629, 271_861_760),
        (Block::Main(3), 616, 265_943_040),
        (Block::Mtp, 633, 271_791_104),
    ] {
        let (_, _, charge) = grow(
            &grown,
            StructuralChange::Grow(GrowthAxis::BlockWidth, Some(owner), 768),
        );
        assert_eq!(charge.config, 1);
        assert_eq!(charge.positions().unwrap(), positions);
        assert_eq!(charge.bytes, bytes);
    }
    let plan = ChargePlan::preflight_edit(&parent, &grown, Some(global), &[], &[], limits).unwrap();
    let altered = Manifest::build(grown.config().clone(), |spec, g, j| {
        if spec.name == "embed_tokens.weight" && j == 605 {
            Ok([1; 32])
        } else {
            zero_hash(g.chunk_elements(j)?)
        }
    })
    .unwrap();
    assert!(plan.verify(&parent, &grown, &altered).is_err());
    assert!(plan.verify(&parent, &altered, &altered).is_err());
    let new_tile_write = Manifest::build(grown.config().clone(), |spec, g, j| {
        if spec.name == "embed_tokens.weight" && j == 1210 {
            Ok([2; 32])
        } else {
            zero_hash(g.chunk_elements(j)?)
        }
    })
    .unwrap();
    assert!(plan.verify(&parent, &grown, &new_tile_write).is_err());
    let destination = region(&grown, "embed_tokens.weight", None, &[(0, 1), (512, 513)]);
    let plan =
        ChargePlan::preflight_edit(&parent, &grown, Some(global), &[destination], &[], limits)
            .unwrap();
    assert_eq!(
        plan.verify(&parent, &grown, &new_tile_write).unwrap(),
        charge
    );
    let migration = ChargePlan::preflight_migration(&parent, &grown, limits)
        .unwrap()
        .charge();
    assert_eq!(migration.positions().unwrap(), 1212 + 2420);

    let mut high = uniform_slots(32);
    high.layers[4].shape = AttentionShape::Linear { b: 32, c: 64 };
    let base = Manifest::zero(high).unwrap();
    let (_, _, charge) = grow(
        &base,
        StructuralChange::Grow(GrowthAxis::KdaChannels, Some(Block::Main(4)), 128),
    );
    assert_eq!(charge.positions().unwrap(), 542);
    assert_eq!(charge.bytes, 210_035_456);
    for (from, to, positions, bytes) in [
        (1792, 2048, 3303, 1_622_046_720),
        (2048, 2304, 3769, 1_838_319_616),
        (2304, 2560, 4130, 2_054_592_512),
    ] {
        let mut config = uniform_slots(32);
        config.h = to.max(2048);
        config.layers[4].h = from;
        let base = Manifest::zero(config).unwrap();
        let change = StructuralChange::Grow(GrowthAxis::BlockWidth, Some(Block::Main(4)), to);
        let plan = StructuralPlan::preflight(&base, change, u128::MAX).unwrap();
        let wide = BudgetLimits {
            positions: 65536,
            ..limits
        };
        let charge = ChargePlan::preflight_edit(&base, plan.layout(), Some(change), &[], &[], wide)
            .unwrap()
            .charge();
        assert_eq!(charge.positions().unwrap(), positions);
        assert_eq!(charge.bytes, bytes);
        assert_eq!(
            ChargePlan::preflight_edit(&base, plan.layout(), Some(change), &[], &[], limits)
                .is_ok(),
            positions <= limits.positions
        );
    }
}

#[test]
fn migration_prices_changed_packed_segments_even_with_equal_flat_shape() {
    let start = Config::nacre();
    let from = start
        .grown(Some(Block::Main(3)), GrowthAxis::KeyChannels, 192)
        .unwrap();
    let to = start
        .grown(Some(Block::Main(3)), GrowthAxis::ValueChannels, 192)
        .unwrap();
    let before = Manifest::zero(from).unwrap();
    let after = Manifest::zero(to).unwrap();
    let name = "layers.3.self_attn.kv_b_proj.weight";
    assert_eq!(before.tensor(name).unwrap(), after.tensor(name).unwrap());
    assert_ne!(
        before.config().packed_axis(name),
        after.config().packed_axis(name)
    );
    let plan = ChargePlan::preflight_migration(&before, &after, BudgetLimits::default()).unwrap();
    for j in 0..after.tensor(name).unwrap().chunks().len() {
        assert!(plan.destination_addresses().any(|entry| entry == (name, j)));
    }
    assert_eq!(plan.charge().positions().unwrap(), 13);
    assert_eq!(plan.charge().bytes, 5_242_880);
    assert_eq!(plan.verify(&before, &after, &after).unwrap(), plan.charge());
}

#[test]
fn sized_manifest_checks_minimum_before_reading_any_block() {
    let mut wire = [0; 512];
    wire[..9].copy_from_slice(&[2, 0, 0, 0, 0, 2, 0, 0, 16]);
    let mut input = std::io::Cursor::new(wire);
    assert!(matches!(
        Manifest::read_sized(&mut input, 512),
        Err(Error::Limit("encoded bytes"))
    ));
    assert_eq!(input.position(), 9);
}

#[test]
fn dense_replacement_preflight_counts_every_launch_address() {
    use std::collections::BTreeMap;

    let launch = Manifest::genesis(Profile::Nacre).unwrap();
    let ordinals = launch
        .geometries()
        .enumerate()
        .map(|(i, (name, _))| (name, i))
        .collect::<BTreeMap<_, _>>();
    let whole_model = structural_bindings(&launch, StructuralChange::AddLayer).unwrap();
    let regions = whole_model
        .iter()
        .map(|binding| {
            binding
                .rebind_at(&launch, ordinals[binding.name.as_str()])
                .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(regions.len(), 2678);
    let plan = ChargePlan::preflight_edit(
        &launch,
        &launch,
        None,
        &regions,
        &[],
        BudgetLimits::default(),
    )
    .unwrap();
    assert_eq!(plan.charge().positions().unwrap(), 8666);
    assert_eq!(plan.charge().bytes, 4_399_307_776);
}
