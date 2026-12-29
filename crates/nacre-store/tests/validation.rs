use std::io::{Cursor, Read};

use nacre_codec::{Decode, Encode, Reader, VarU64};
use nacre_model::{Block, Config, ExpertSlot, FeedForward, Profile};
use nacre_store::*;

fn assert_bad_manifest(bytes: &[u8], index: usize, replacement: &[u8]) {
    let mut invalid = bytes.to_vec();
    invalid[index..index + replacement.len()].copy_from_slice(replacement);
    assert!(
        Manifest::decode(&invalid).is_err(),
        "accepted manifest mutation at {index}"
    );
}
fn manifest_offsets(bytes: &[u8]) -> (usize, usize, usize, usize, usize) {
    // Tiny genesis: skip fixed header, dense block, 3 MoE main blocks and MTP.
    let tensor_count = 5 + 6 + 4 * (6 + 12 * 5);
    let mut r = Reader::new(&bytes[tensor_count..]);
    assert_eq!(VarU64::decode(&mut r).unwrap().0, 281);
    let name_count = bytes.len() - r.remaining();
    let name_len = VarU64::decode(&mut r).unwrap().0 as usize;
    r.take(name_len).unwrap();
    let rank = bytes.len() - r.remaining();
    let n = VarU64::decode(&mut r).unwrap().0 as usize;
    let dims = bytes.len() - r.remaining();
    r.take(4 * n).unwrap();
    let chunk_count = bytes.len() - r.remaining();
    (tensor_count, name_count, rank, dims, chunk_count)
}
#[test]
fn strict_manifest_decode() {
    let manifest = Manifest::genesis(Profile::NacreTiny).unwrap();
    let bytes = manifest.encode().unwrap();
    for (offset, change) in [
        (0, vec![2]),
        (2, vec![2]),
        (3, vec![1]),
        (4, vec![3]),
        (5, vec![1]),
        (5, vec![2]),
        (6, 0u32.to_le_bytes().to_vec()),
        (6, 49u32.to_le_bytes().to_vec()),
        (10, vec![1]),
        (16, vec![7]),
        (21, vec![2]),
        (22, 0u32.to_le_bytes().to_vec()),
        (22, 256u32.to_le_bytes().to_vec()),
        (209, vec![1]),
    ] {
        assert_bad_manifest(&bytes, offset, &change);
    }
    let (tensor_count, name_count, rank, dims, chunk_count) = manifest_offsets(&bytes);
    for (index, replacement) in [
        (tensor_count, vec![0]),
        (name_count, vec![0]),
        (name_count, vec![129, 1]),
        (name_count + 1, vec![0xff]),
        (name_count + 1, vec![b'x']),
        (rank, vec![0]),
        (rank, vec![4]),
        (dims, vec![0, 0, 0, 0]),
        (dims + 4, vec![15, 0, 0, 0]),
        (chunk_count, vec![0]),
        (chunk_count, vec![39]),
    ] {
        assert_bad_manifest(&bytes, index, &replacement);
    }
    // Nonminimal count, overflowing varint and over-limit dimensions/counts.
    for replacement in [vec![0x84, 0], vec![0xff; 10], vec![0x81, 0x20]] {
        let mut bad = bytes.clone();
        bad.splice(4..5, replacement);
        assert!(Manifest::decode(&bad).is_err());
    }
    let mut bad = bytes.clone();
    bad.splice(tensor_count..tensor_count + 2, [0x81, 0x80, 0x80, 0x02]);
    assert!(Manifest::decode(&bad).is_err());
    let mut bad = bytes.clone();
    bad.push(0);
    assert!(Manifest::decode(&bad).is_err());
    for end in [
        0,
        1,
        5,
        21,
        tensor_count,
        tensor_count + 10,
        bytes.len() - 1,
    ] {
        assert!(Manifest::decode(&bytes[..end]).is_err());
    }
    let mut config = Config::nacre_tiny();
    if let FeedForward::Moe { slots, .. } = &mut config.layers[1].feed_forward {
        for s in &mut slots[7..] {
            s.enabled = false;
        }
    }
    assert!(Manifest::zero(config).is_err());
    // One digest cannot stand for different implied lengths.
    assert!(Manifest::build(Config::nacre_tiny(), |_, _, _| Ok([1; 32])).is_err());
    let mut bytes = manifest.encode().unwrap();
    let digest = zero_hash(1).unwrap();
    // Replace the first full chunk digest with the already referenced digest
    // of an incompatible length (16 is guaranteed to occur in tiny).
    let (_, _, _, _, offset) = manifest_offsets(&bytes);
    bytes[offset + 1..offset + 33].copy_from_slice(&zero_hash(16).unwrap());
    assert!(Manifest::decode(&bytes).is_err());
    assert_ne!(digest, zero_hash(16).unwrap());
}

#[test]
fn shared_preflight_rejects_growth_before_digest_materialization() {
    let mut config = Config::nacre_historical();
    let set_slots = |config: &mut Config, count: u32| {
        let FeedForward::Moe { width, slots } = &mut config.layers[3].feed_forward else {
            panic!()
        };
        *width = 1_048_576;
        *slots = (0..count)
            .map(|id| ExpertSlot { id, enabled: true })
            .collect();
    };
    set_slots(&mut config, 700);
    assert!(Manifest::layout_stats(&config).is_err());
    assert!(
        Manifest::build(config.clone(), |_, _, _| panic!(
            "layout rejected before digest callback"
        ))
        .is_err()
    );
    // A streaming decoder must reject the same structural layout from its
    // config prefix, without needing any of the impossible digest records.
    let mut prefix = vec![1, 0, 0, 0];
    VarU64(config.n as u64).encode(&mut prefix);
    for layer in config.layers.iter().chain(std::iter::once(&config.mtp)) {
        let (width, slots) = match &layer.feed_forward {
            FeedForward::Dense { width } => (*width, &[][..]),
            FeedForward::Moe { width, slots } => (*width, slots.as_slice()),
        };
        layer.bypass.encode(&mut prefix);
        (width as u32).encode(&mut prefix);
        VarU64(slots.len() as u64).encode(&mut prefix);
        for slot in slots {
            slot.id.encode(&mut prefix);
            slot.enabled.encode(&mut prefix);
        }
    }
    assert!(matches!(
        Manifest::read_historical(prefix.as_slice()),
        Err(Error::Limit("total chunk references"))
    ));
    // Independent Python reference arithmetic over NACRE.names() with
    // only layer 3's MLP replaced: 680 slots remain legal, 681 exceed the
    // aggregate reference cap (67,194,075). No digest vectors are allocated.
    set_slots(&mut config, 680);
    let stats = config.layout_stats().unwrap();
    assert_eq!(
        stats,
        nacre_model::LayoutStats {
            parameters: 4_397_151_643_302,
            tensors: 7_343,
            chunk_references: 67_095_771,
            encoded_bytes: 2_147_442_155,
        }
    );
    assert_eq!(
        Manifest::layout_stats(&config).unwrap(),
        ManifestStats {
            parameters: 4_397_151_643_302,
            tensors: 7_343,
            chunk_references: 67_095_771,
            encoded_bytes: 2_147_442_155,
        }
    );
    assert!(transition(&config, StructuralChange::Allocate(Block::Main(3), 680)).is_err());
    set_slots(&mut config, 681);
    assert!(config.layout_stats().is_err());
}

#[test]
fn preflight_matches_materialized_layout_with_gaps_and_digit_boundaries() {
    let mut config = transition(&Config::nacre_tiny(), StructuralChange::AddLayer).unwrap();
    for layer in config
        .layers
        .iter_mut()
        .chain(std::iter::once(&mut config.mtp))
    {
        if let FeedForward::Moe { width, slots } = &mut layer.feed_forward {
            *width += 16;
            for id in [255, 256, 999, 1000, u32::MAX] {
                slots.push(ExpertSlot { id, enabled: false });
            }
        }
    }
    let stats = config.layout_stats().unwrap();
    let manifest = Manifest::zero(config).unwrap();
    let bytes = manifest.encode().unwrap();
    assert_eq!(stats.parameters, manifest.stats().parameters);
    assert_eq!(stats.tensors, manifest.tensors().len() as u128);
    assert_eq!(
        stats.chunk_references,
        manifest
            .tensors()
            .iter()
            .map(|t| t.chunks().len() as u128)
            .sum::<u128>()
    );
    assert_eq!(stats.encoded_bytes, bytes.len() as u128);
    assert_eq!(Manifest::decode(&bytes).unwrap(), manifest);
}

#[test]
fn chunk_encoding_validation() {
    for data in [
        vec![0; 4],
        vec![],
        vec![0; 3],
        vec![0; CHUNK_BYTES + 4],
        0x7f800000u32.to_le_bytes().to_vec(),
        0xffc00000u32.to_le_bytes().to_vec(),
    ] {
        assert!(Chunk::new(data).is_err());
    }
    let negative_zero = 0x80000000u32.to_le_bytes().to_vec();
    let chunk = Chunk::new(negative_zero.clone()).unwrap();
    assert_ne!(chunk.digest(), zero_hash(1).unwrap());
    assert_eq!(chunk.encode().unwrap(), [1, 0, 4, 0, 0, 0, 128]);
    assert_eq!(Chunk::decode(&chunk.encode().unwrap()).unwrap(), chunk);
    assert!(chunk.verify(chunk.digest(), 2).is_err());
    assert!(chunk.verify([0; 32], 1).is_err());
    assert!(Chunk::decode(&[2, 0, 4, 0, 0, 0, 128]).is_err());
    assert!(Chunk::decode(&[1, 0, 0x84, 0, 0, 0, 0, 128]).is_err());
    assert!(Chunk::decode(&[1, 0, 4, 0, 0, 0, 128, 0]).is_err());
    assert!(Chunk::decode(&[1, 0, 4, 0, 0, 0]).is_err());
    assert!(Chunk::decode(&[1, 0, 0x84, 0x80, 0x10]).is_err());
    for bits in [1u32, 0x807fffff, 0x41800000] {
        assert!(validate_scored_bytes(&bits.to_le_bytes()).is_ok());
    }
    assert!(validate_scored_bytes(&0x41800001u32.to_le_bytes()).is_err());
    assert!(validate_bytes(&0x41800001u32.to_le_bytes()).is_ok());
    let full = Chunk::new(vec![1; CHUNK_BYTES]).unwrap();
    assert_eq!(full.encode().unwrap().len(), 262149);
    assert_eq!(Chunk::decode(&full.encode().unwrap()).unwrap(), full);
}

fn region_by_name(m: &Manifest, name: &str, slot: Option<u32>, axes: Vec<Span>) -> Region {
    Region {
        tensor_id: m.tensors().iter().position(|t| t.name() == name).unwrap() as u64,
        slot,
        axes,
    }
}
#[test]
fn region_bindings_and_boundaries() {
    let mut config = Config::nacre_tiny();
    let FeedForward::Moe { slots, .. } = &mut config.layers[1].feed_forward else {
        panic!()
    };
    slots[10].id = 256;
    slots[11].id = u32::MAX;
    let m = Manifest::zero(config.clone()).unwrap();
    assert_eq!(Manifest::decode(&m.encode().unwrap()).unwrap(), m);
    let name = "layers.1.mlp.gate.weight";
    let r = region_by_name(
        &m,
        name,
        Some(256),
        vec![Span { lo: 10, hi: 11 }, Span { lo: 0, hi: 16 }],
    );
    assert_eq!(r.resolve(&m).unwrap().slot_row, Some(10));
    assert_eq!(r.encode().unwrap().len(), 30);
    assert_eq!(Region::decode(&r.encode().unwrap()).unwrap(), r);
    let mut bad = r.clone();
    bad.slot = None;
    assert!(bad.resolve(&m).is_err());
    bad.slot = Some(255);
    assert!(bad.resolve(&m).is_err());
    bad.slot = Some(256);
    bad.axes[0] = Span { lo: 9, hi: 10 };
    assert!(bad.resolve(&m).is_err());
    bad.axes[0] = Span { lo: 10, hi: 12 };
    assert!(bad.resolve(&m).is_err());
    let ex = region_by_name(
        &m,
        "layers.1.mlp.experts.256.down_proj.weight",
        Some(256),
        vec![Span { lo: 0, hi: 1 }, Span { lo: 0, hi: 16 }],
    );
    assert_eq!(ex.resolve(&m).unwrap().slot_row, Some(10));
    let mut bad = ex.clone();
    bad.slot = Some(255);
    assert!(bad.resolve(&m).is_err());
    let plain = region_by_name(
        &m,
        "layers.0.mlp.gate_proj.weight",
        None,
        vec![Span { lo: 0, hi: 1 }, Span { lo: 0, hi: 1 }],
    );
    assert!(plain.resolve(&m).is_ok());
    let mut bad = plain.clone();
    bad.slot = Some(0);
    assert!(bad.resolve(&m).is_err());
    bad.slot = None;
    bad.tensor_id = u64::MAX;
    assert!(bad.resolve(&m).is_err());
    let mut bad = plain.clone();
    bad.axes.clear();
    assert!(bad.resolve(&m).is_err());
    let mut bad = plain.clone();
    bad.axes[1].hi = 17;
    assert!(bad.resolve(&m).is_err());
    let mut bad = r.encode().unwrap();
    bad[8] = 2;
    assert!(Region::decode(&bad).is_err());
    let mut bad = r.encode().unwrap();
    bad.push(0);
    assert!(Region::decode(&bad).is_err());
    let moved = Manifest::zero(
        transition(&config, StructuralChange::Allocate(Block::Main(1), 255)).unwrap(),
    )
    .unwrap();
    let moved_ex = region_by_name(
        &moved,
        "layers.1.mlp.experts.256.down_proj.weight",
        Some(256),
        ex.axes.clone(),
    );
    assert_ne!(ex.resolve(&m).unwrap(), moved_ex.resolve(&moved).unwrap());
    assert_eq!(slot_address(u32::MAX), (u32::MAX / 288, u32::MAX % 288));
    assert_eq!(slot_id(u32::MAX / 288, u32::MAX % 288).unwrap(), u32::MAX);
    assert!(slot_id(u32::MAX / 288, u32::MAX % 288 + 1).is_err());
    let x = region_by_name(
        &m,
        "embed_tokens.weight",
        None,
        vec![Span { lo: 4095, hi: 4097 }, Span { lo: 8, hi: 16 }],
    );
    let f = x.footprint(&m, 2).unwrap();
    assert_eq!(f[&0], vec![262112..262144]);
    assert_eq!(f[&1], vec![32..64]);
    let adjacent = region_by_name(
        &m,
        "embed_tokens.weight",
        None,
        vec![Span { lo: 4095, hi: 4097 }, Span { lo: 0, hi: 8 }],
    );
    assert!(
        !x.resolve(&m)
            .unwrap()
            .conflicts(&adjacent.resolve(&m).unwrap())
    );
    assert!(x.resolve(&m).unwrap().conflicts(&x.resolve(&m).unwrap()));
    let all = region_by_name(
        &m,
        "layers.0.self_attn.q_conv1d.weight",
        None,
        vec![
            Span { lo: 0, hi: 16 },
            Span { lo: 0, hi: 1 },
            Span { lo: 0, hi: 4 },
        ],
    );
    assert_eq!(all.footprint(&m, 1).unwrap()[&0], vec![0..256]);
    assert_eq!(all.cells().unwrap(), 64);
}

#[test]
fn config_transition_rules() {
    let cfg = Config::nacre_tiny();
    let allocated = transition(&cfg, StructuralChange::Allocate(Block::Mtp, 256)).unwrap();
    verify_transition(
        &cfg,
        &allocated,
        Some(StructuralChange::Allocate(Block::Mtp, 256)),
    )
    .unwrap();
    assert!(verify_transition(&cfg, &allocated, None).is_err());
    assert!(transition(&cfg, StructuralChange::Allocate(Block::Main(0), 100)).is_err());
    assert!(transition(&cfg, StructuralChange::Allocate(Block::Mtp, 0)).is_err());
    assert!(transition(&cfg, StructuralChange::Enable(Block::Mtp, 0)).is_err());
    assert!(transition(&cfg, StructuralChange::Enable(Block::Mtp, 100)).is_err());
    assert!(transition(&cfg, StructuralChange::Widen(Block::Mtp, 17)).is_err());
    assert!(transition(&cfg, StructuralChange::ClearBypass(0)).is_err());
    let enabled = transition(&allocated, StructuralChange::Enable(Block::Mtp, 256)).unwrap();
    assert_eq!(
        transition(&enabled, StructuralChange::Release(Block::Mtp, 256)).unwrap(),
        cfg
    );
    let mut few = cfg.clone();
    if let FeedForward::Moe { slots, .. } = &mut few.mtp.feed_forward {
        *slots = (0..8).map(|id| ExpertSlot { id, enabled: true }).collect();
    }
    assert!(transition(&few, StructuralChange::Release(Block::Mtp, 0)).is_err());
    let appended = transition(&cfg, StructuralChange::AddLayer).unwrap();
    assert!(appended.layers[4].bypass);
    assert!(
        !transition(&appended, StructuralChange::ClearBypass(4))
            .unwrap()
            .layers[4]
            .bypass
    );
    assert_eq!(appended.mtp, cfg.mtp);
}

/// The object reader must tolerate arbitrary transport fragmentation.
struct Fragmented(Cursor<Vec<u8>>);
impl Read for Fragmented {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let n = out.len().min(7);
        self.0.read(&mut out[..n])
    }
}
#[test]
fn streamed_indexes_and_patch_rejections() {
    let a = Manifest::genesis(Profile::NacreTiny).unwrap();
    let b = Manifest::build(a.config().clone(), |spec, g, j| {
        let length = g.chunk_elements(j)?;
        if ["lm_head.weight", "norm.weight"].contains(&spec.name.as_str()) && j == 0 {
            let mut data = vec![0; length * 4];
            data[0] = 1;
            chunk_hash(&data)
        } else {
            zero_hash(length)
        }
    })
    .unwrap();
    let release = |m: &Manifest, height| Release {
        network: nacre_codec::Network::Devnet,
        fork: 0,
        block_id: [height as u8; 32],
        point: Point {
            height,
            model: m.model_hash(),
        },
    };
    let patch = Patch::build(release(&a, 0), release(&b, 1), &a, b.clone()).unwrap();
    assert_eq!(
        Manifest::read(Fragmented(Cursor::new(a.encode().unwrap()))).unwrap(),
        a
    );
    assert_eq!(
        Patch::read(Fragmented(Cursor::new(patch.encode().unwrap()))).unwrap(),
        patch
    );
    let bytes = patch.encode().unwrap();
    let offset = 2 + 2 * RELEASE_BYTES + b.stats().encoded_bytes as usize;
    assert_eq!(bytes[offset], 2);
    let mut bad = bytes.clone();
    bad[0] = 2;
    assert!(Patch::decode(&bad).is_err());
    let mut bad = bytes.clone();
    bad[2] = 2;
    assert!(Patch::decode(&bad).is_err());
    let mut bad = bytes.clone();
    bad[2 + RELEASE_BYTES + 50] ^= 1;
    assert!(Patch::decode(&bad).is_err());
    let mut bad = bytes.clone();
    bad[offset + 1..offset + 33].copy_from_slice(&patch.missing()[1]);
    assert!(Patch::decode(&bad).is_err());
    let mut bad = bytes.clone();
    bad[offset + 1..offset + 33].copy_from_slice(&patch.missing()[1]);
    bad[offset + 33..].copy_from_slice(&patch.missing()[0]);
    assert!(Patch::decode(&bad).is_err());
    let mut bad = bytes.clone();
    bad[offset + 1..offset + 33].copy_from_slice(&[0; 32]);
    assert!(Patch::decode(&bad).is_err());
    let mut bad = bytes.clone();
    bad[offset + 1..offset + 33].copy_from_slice(&zero_hash(16).unwrap());
    assert!(Patch::decode(&bad).is_err());
    let mut bad = bytes.clone();
    bad[offset] = 1;
    bad.truncate(offset + 33);
    let incomplete = Patch::decode(&bad).unwrap();
    assert!(incomplete.verify(&a, |_, _| Ok(())).is_err());
    let mut bad = bytes.clone();
    bad.splice(offset..offset + 1, [0x82, 0]);
    assert!(Patch::decode(&bad).is_err());
    let mut bad = bytes.clone();
    bad.splice(offset..offset + 1, [0x81, 0x80, 0x80, 0x20]);
    assert!(Patch::decode(&bad).is_err());
    let mut bad = bytes.clone();
    bad.push(0);
    assert!(Patch::decode(&bad).is_err());
    assert!(Patch::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut bad = patch.source().encode();
    bad[0] = 2;
    assert!(Release::decode(&bad).is_err());
    assert!(Release::decode(&bad[..81]).is_err());
    assert!(Release::decode(&[0; 83]).is_err());
    assert!(patch.verify(&b, |_, _| Ok(())).is_err());
}

#[test]
fn release_network_zero_rejected_at_every_reader() {
    let manifest = Manifest::genesis(Profile::NacreTiny).unwrap();
    let point = Point {
        height: 0,
        model: manifest.model_hash(),
    };
    assert!(Release::new(0, 0, [0; 32], point).is_err());
    for network in [1, 4, u32::MAX] {
        let release = Release::new(network, 0, [7; 32], point).unwrap();
        let wire = release.encode();
        assert_eq!(&wire[2..6], &network.to_le_bytes());
        assert_eq!(&wire[6..10], &[0; 4]);
        assert_eq!(Release::decode(&wire).unwrap(), release);
        assert_eq!(
            Release::read(Fragmented(Cursor::new(wire.to_vec()))).unwrap(),
            release
        );
        assert_eq!(
            Release::decode_from(&mut Reader::new(&wire)).unwrap(),
            release
        );

        let mut bad = wire;
        bad[2..6].fill(0);
        assert!(Release::decode(&bad).is_err());
        assert!(Release::read(Fragmented(Cursor::new(bad.to_vec()))).is_err());
        let mut embedded = bad.to_vec();
        embedded.push(7);
        let mut reader = Reader::new(&embedded);
        assert!(Release::decode_from(&mut reader).is_err());
        assert_eq!(reader.remaining(), embedded.len());

        let target = Release {
            fork: 1,
            block_id: [8; 32],
            ..release
        };
        let patch = Patch::build(release, target, &manifest, manifest.clone()).unwrap();
        // A branch switch requires an authenticated endpoint pair.
        assert!(
            patch
                .verify(&manifest, |_, _| Err(Error::Invalid("unselected branch")))
                .is_err()
        );
        patch
            .verify(&manifest, |source, actual| {
                assert_eq!((*source, *actual), (release, target));
                Ok(())
            })
            .unwrap();
        let wire = patch.encode().unwrap();
        let mut wrong_network = wire.clone();
        let other_network = if network == 1 { 4u32 } else { 1u32 };
        let target_network = 2 + RELEASE_BYTES + 2;
        wrong_network[target_network..target_network + 4]
            .copy_from_slice(&other_network.to_le_bytes());
        assert!(Patch::decode(&wrong_network).is_err());
        assert!(Patch::read(Fragmented(Cursor::new(wrong_network))).is_err());
        for endpoints in [[true, false], [false, true], [true, true]] {
            let mut bad = wire.clone();
            for (endpoint, zero) in endpoints.into_iter().enumerate() {
                if zero {
                    let offset = 2 + endpoint * RELEASE_BYTES + 2;
                    bad[offset..offset + 4].fill(0);
                }
            }
            assert!(Patch::decode(&bad).is_err());
            assert!(Patch::read(Fragmented(Cursor::new(bad.clone()))).is_err());
            assert!(
                Patch::read_sized(Fragmented(Cursor::new(bad.clone())), bad.len() as u128).is_err()
            );
        }
    }
    let source = Release::new(1, 0, [0; 32], point).unwrap();
    let target = Release::new(4, 0, [0; 32], point).unwrap();
    assert!(Patch::build(source, target, &manifest, manifest.clone()).is_err());
}

#[test]
fn exact_bounds_and_embedded_records() {
    struct NoRead;
    impl Read for NoRead {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            panic!("oversized object should be rejected before reading")
        }
    }
    assert!(Manifest::read_sized(NoRead, MAX_MANIFEST_BYTES + 1).is_err());
    assert!(Patch::read_sized(NoRead, MAX_PATCH_BYTES + 1).is_err());
    assert!(Chunk::read_requested(NoRead, zero_hash(1).unwrap(), 1).is_err());
    assert!(Chunk::read_requested(NoRead, [0; 32], CHUNK_ELEMENTS + 1).is_err());
    assert!(Geometry::linear(&[0]).is_err());
    assert!(Geometry::linear(&[1, 2, 3, 4]).is_err());
    let max = u32::MAX as usize;
    assert!(Geometry::linear(&[max, max]).is_ok());
    assert!(Geometry::linear(&[max, max, max]).is_err());
    let mut huge = Config::nacre();
    if let FeedForward::Moe { width, slots } = &mut huge.layers[3].feed_forward {
        *width = 1048576;
        *slots = (0..65537)
            .map(|id| ExpertSlot { id, enabled: true })
            .collect();
    }
    assert!(Manifest::layout_stats(&huge).is_ok());
    let chunk = Chunk::new(0x80000000u32.to_le_bytes().to_vec()).unwrap();
    assert_eq!(
        Chunk::read_requested(chunk.encode().unwrap().as_slice(), chunk.digest(), 1).unwrap(),
        chunk
    );
    assert!(Chunk::read_requested(chunk.encode().unwrap().as_slice(), chunk.digest(), 2).is_err());
    assert!(Chunk::read_requested(chunk.encode().unwrap().as_slice(), [0; 32], 1).is_err());
    let manifest = Manifest::genesis(Profile::NacreTiny).unwrap();
    let release = Release {
        network: nacre_codec::Network::Devnet,
        fork: 0,
        block_id: [0; 32],
        point: Point {
            height: 0,
            model: manifest.model_hash(),
        },
    };
    let region = region_by_name(&manifest, "norm.weight", None, vec![Span { lo: 0, hi: 16 }]);
    let mut embedded = release.encode().to_vec();
    embedded.extend(region.encode().unwrap());
    embedded.push(7);
    let mut reader = Reader::new(&embedded);
    assert_eq!(Release::decode_from(&mut reader).unwrap(), release);
    assert_eq!(Region::decode_from(&mut reader).unwrap(), region);
    assert_eq!(reader.remaining_bytes(), &[7]);
    let mut duplicated = manifest.encode().unwrap();
    let name = b"layers.0.self_attn.k_proj.weight";
    let at = duplicated
        .windows(name.len())
        .position(|w| w == name)
        .unwrap();
    duplicated[at..at + name.len()].copy_from_slice(b"layers.0.self_attn.q_proj.weight");
    assert!(Manifest::decode(&duplicated).is_err());
    let mut reversed = manifest.encode().unwrap();
    let q = b"layers.0.self_attn.q_proj.weight";
    let k = b"layers.0.self_attn.k_proj.weight";
    let (a, b) = (
        reversed.windows(q.len()).position(|w| w == q).unwrap(),
        reversed.windows(k.len()).position(|w| w == k).unwrap(),
    );
    reversed[a..a + q.len()].copy_from_slice(k);
    reversed[b..b + k.len()].copy_from_slice(q);
    assert!(Manifest::decode(&reversed).is_err());
    assert!(
        Manifest::read_sized(
            manifest.encode().unwrap().as_slice(),
            manifest.stats().encoded_bytes + 1
        )
        .is_err()
    );
    let appended =
        Manifest::zero(transition(manifest.config(), StructuralChange::AddLayer).unwrap()).unwrap();
    let rebound = region
        .resolve(&manifest)
        .unwrap()
        .rebind(&appended)
        .unwrap();
    assert_ne!(region.tensor_id, rebound.tensor_id);
    assert_eq!(
        region.resolve(&manifest).unwrap(),
        rebound.resolve(&appended).unwrap()
    );
    let plan = ChargePlan::preflight_edit(
        &manifest,
        &appended,
        Some(StructuralChange::AddLayer),
        &[],
        &[],
        BudgetLimits::default(),
    )
    .unwrap();
    assert_eq!(plan.charge().config, 1);
    assert!(
        ChargePlan::preflight_edit(
            &manifest,
            &appended,
            None,
            &[],
            &[],
            BudgetLimits::default()
        )
        .is_err()
    );
}

#[test]
fn grow_axis_scope_stride_and_inclusive_bounds() {
    let start = Config::nacre();
    use GrowthAxis::*;
    let grow = |axis, block, to| StructuralChange::Grow(axis, block, to);
    for change in [
        grow(Residual, None, 512),
        grow(Residual, None, 513),
        grow(KdaHeads, Some(Block::Main(0)), u32::MAX as usize),
        grow(MlaHeads, Some(Block::Mtp), u32::MAX as usize),
        grow(Residual, Some(Block::Mtp), 768),
        grow(BlockWidth, None, 768),
        grow(BlockWidth, Some(Block::Main(16)), 768),
        grow(BlockWidth, Some(Block::Mtp), 768),
        grow(KdaHeads, Some(Block::Main(3)), 9),
        grow(KdaChannels, Some(Block::Mtp), 128),
        grow(KdaChannels, Some(Block::Main(0)), 127),
        grow(QueryRank, Some(Block::Main(4)), 320),
    ] {
        assert!(transition(&start, change).is_err(), "{change:?}");
    }
    assert!(transition(&Config::nacre_tiny(), grow(Residual, None, 768)).is_err());
    assert!(transition(&Config::nacre_historical(), grow(Residual, None, 2304)).is_err());
    let mut edge = start.clone();
    edge.h = 7936;
    let wide = transition(&edge, grow(Residual, None, 8192)).unwrap();
    assert_eq!(wide.h, 8192);
    assert_eq!(
        transition(&wide, grow(Residual, None, 8448)).unwrap().h,
        8448
    );
    assert_eq!(
        transition(&start, grow(Residual, None, 1024)).unwrap().h,
        1024
    );
    assert_eq!(wide.layers, start.layers);
    assert_eq!(wide.mtp, start.mtp);
    let appended = transition(&wide, StructuralChange::AddLayer).unwrap();
    assert_eq!(appended.layers[16].h, 8192);
    assert_eq!(appended.layers[16].shape, start.layers[0].shape);
    assert!(appended.layers[16].bypass);
}
