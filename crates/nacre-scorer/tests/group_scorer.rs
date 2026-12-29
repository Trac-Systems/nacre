//! Spec 02/03 model-bound vectors and a manual CPU timing fixture.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use nacre_codec::{Decode, Encode, Hash, HashContext, VarU64, h};
use nacre_model::{
    AttentionShape, Block, Config, FeedForward, GrowthAxis, LayerConfig, Profile, Weights,
};
use nacre_scorer::cost::WorkCost;
use nacre_scorer::nonlinear::{log, rms_divisor, softmax};
use nacre_scorer::{
    Answer, Case, Failure, GroupProjector, Mode, Probe, Projector, QuantizedWeights, Scorer,
    ScorerBundle, Sequence, V, Vector, token_loss,
};

fn hex(digest: Hash) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn encode_count(count: usize, bytes: &mut Vec<u8>) {
    VarU64(count as u64).encode(bytes);
}

fn encode_block(layer: &LayerConfig, format: u16, bytes: &mut Vec<u8>) {
    layer.bypass.encode(bytes);
    match &layer.feed_forward {
        FeedForward::Dense { width } => {
            (*width as u32).encode(bytes);
            encode_count(0, bytes);
        }
        FeedForward::Moe { width, slots } => {
            (*width as u32).encode(bytes);
            encode_count(slots.len(), bytes);
            for slot in slots {
                slot.id.encode(bytes);
                slot.enabled.encode(bytes);
            }
        }
    }
    if format == 2 {
        (layer.h as u32).encode(bytes);
        let dims = match layer.shape {
            AttentionShape::Linear { b, c } => vec![b, c],
            AttentionShape::Sparse {
                a,
                u,
                w,
                q,
                k,
                j,
                i,
            } => vec![a, u, w, q, k, j, i],
        };
        for dim in dims {
            (dim as u32).encode(bytes);
        }
    }
}

/// Independent encoding of the fixture, cross-checked against the store model hash.
fn manifest_bytes(weights: &QuantizedWeights) -> Vec<u8> {
    let config = weights.config();
    let mut bytes = vec![];
    config.manifest_format().encode(&mut bytes);
    match config.profile {
        Profile::Nacre => 0u8,
        Profile::NacreTiny => 1u8,
    }
    .encode(&mut bytes);
    0u8.encode(&mut bytes); // tokenizer profile 0
    if config.manifest_format() == 2 {
        (config.h as u32).encode(&mut bytes);
    }
    encode_count(config.layers.len(), &mut bytes);
    for layer in &config.layers {
        encode_block(layer, config.manifest_format(), &mut bytes);
    }
    encode_block(&config.mtp, config.manifest_format(), &mut bytes);
    let table = config.tensor_table().unwrap();
    encode_count(table.len(), &mut bytes);
    for tensor in table {
        encode_count(tensor.name.len(), &mut bytes);
        bytes.extend_from_slice(tensor.name.as_bytes());
        encode_count(tensor.shape.len(), &mut bytes);
        for dim in tensor.shape {
            (dim as u32).encode(&mut bytes);
        }
        let blocks = weights.blocks(&tensor.name).unwrap();
        encode_count(blocks.len(), &mut bytes);
        for block in blocks {
            block.key().digest.encode(&mut bytes);
        }
    }
    bytes
}

fn chunk_positions(weights: &QuantizedWeights) -> Vec<(usize, usize, Hash, usize)> {
    let mut positions = Vec::new();
    for (ordinal, spec) in weights.config().tensor_table().unwrap().iter().enumerate() {
        for block in weights.blocks(&spec.name).unwrap() {
            let key = block.key();
            positions.push((ordinal, key.chunk, key.digest, key.elements));
        }
    }
    positions
}

fn score_vector(scorer: &Scorer, expected_loss: u64) -> (Hash, Hash) {
    let job = Sequence {
        ids: vec![0, 0],
        first: 1,
    };
    let manifest = manifest_bytes(scorer.quantized_weights());
    assert_eq!(
        manifest.len() as u128,
        scorer.config().layout_stats().unwrap().encoded_bytes
    );
    let digest = h(HashContext::Manifest, &manifest);
    assert_eq!(scorer.quantized_weights().model_hash(), digest);
    let loss = scorer.score(std::slice::from_ref(&job)).unwrap()[0];
    assert_eq!(loss, expected_loss);
    let vector = Vector {
        manifest: digest,
        job: Case::Sequence(job),
        probes: vec![],
        answer: Answer::Loss { loss },
    };
    let encoded = vector.encode_to_vec();
    assert_eq!(encoded.len(), 58);
    assert_eq!(&encoded[..2], &[1, 0]);
    assert_eq!(&encoded[2..34], &digest);
    assert_eq!(
        &encoded[34..50],
        &[0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0]
    );
    assert_eq!(&encoded[50..], &loss.to_le_bytes());
    (digest, vector.id().unwrap())
}

#[test]
fn tiny_genesis_and_fixture_patch_score_vectors() {
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let genesis = Scorer::from_weights(&weights).unwrap();
    let (manifest, vector) = score_vector(&genesis, 51_326_602_525);
    assert_eq!(
        hex(manifest),
        "9e757cede46685c8a001911521088b92a4fddf5a99317fe211e17372ff5fa17f"
    );
    assert_eq!(
        hex(vector),
        "6a17302e401e42c04fff867c6e50baa0d233a8296f76a8561b6a7ae40ba2bcbe"
    );
    let genesis_positions = chunk_positions(genesis.quantized_weights());
    assert_eq!(genesis_positions.len(), 355);
    assert_eq!(
        genesis.choices(&[0], &[2, 1]).unwrap().masses,
        [nacre_scorer::P as u32; 2]
    );
    assert_eq!(
        genesis
            .generate(&[0], 2, Mode::Seeded([0; 32]))
            .unwrap()
            .ids,
        [112407, 119568]
    );

    // Spec 02's patch changes exactly the leading word of these three
    // tensors. It introduces two distinct canonical fields.
    for (ordinal, name) in [
        (0, "embed_tokens.weight"),
        (218, "norm.weight"),
        (219, "lm_head.weight"),
    ] {
        assert_eq!(weights.table()[ordinal].name, name);
        weights.tensor_mut(name).unwrap()[0] = f32::from_bits(0x3f80_0000);
    }
    let patched = Scorer::from_weights(&weights).unwrap();
    let (manifest, vector) = score_vector(&patched, 34_150_315_928);
    assert_eq!(
        hex(manifest),
        "8fdf0cdc1fe71b4a66ce2941d45db5f23c9cfd0b776fbb6515b951fa7bee753a"
    );
    assert_eq!(
        hex(vector),
        "ddcc85e565adf3b2f11c0f7be1bcfa9641536239932d8ba71a9aa62f1064a87a"
    );
    let patched_positions = chunk_positions(patched.quantized_weights());
    let changed = genesis_positions
        .iter()
        .zip(&patched_positions)
        .filter_map(|(old, new)| (old != new).then_some(*new))
        .collect::<Vec<_>>();
    assert_eq!(
        changed
            .iter()
            .map(|(ordinal, chunk, _, size)| (*ordinal, *chunk, *size))
            .collect::<Vec<_>>(),
        [(0, 0, 65536), (218, 0, 16), (219, 0, 65536)]
    );
    assert_eq!(
        hex(changed[0].2),
        "c3a27df89e887998e73946aeea6d01236bab72e547e2c5bacfe2bd581988d69a"
    );
    assert_eq!(
        hex(changed[1].2),
        "fe5c39b5b49c2addf66080dcec0e59a082418945928ba9abf0cc651314332a8f"
    );
    assert_eq!(changed[0].2, changed[2].2);
    let before = genesis_positions
        .iter()
        .map(|pos| pos.2)
        .collect::<BTreeSet<_>>();
    let after = patched_positions
        .iter()
        .map(|pos| pos.2)
        .collect::<BTreeSet<_>>();
    assert_eq!(after.difference(&before).count(), 2);
    assert_eq!(before.difference(&after).count(), 0);

    for name in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
        let block = &patched.quantized_weights().blocks(name).unwrap()[0];
        assert_eq!(block.scales()[0], nacre_scorer::M as u32);
        assert_eq!(block.codes()[0], 127);
        assert!(block.codes()[1..].iter().all(|&q| q == 0));
    }
    let embedding = GroupProjector
        .read_embedding(
            patched
                .quantized_weights()
                .row("embed_tokens.weight", 0)
                .unwrap(),
        )
        .unwrap();
    assert_eq!(embedding.values[0], 65536);
    assert!(embedding.values[1..].iter().all(|&x| x == 0));
    assert_eq!(rms_divisor(&embedding.values).unwrap(), 16386);
    let mut session = patched.session().unwrap();
    let hidden = session.push_hidden(0).unwrap();
    assert_eq!(hidden[0], 262_112);
    assert!(hidden[1..].iter().all(|&x| x == 0));
    let head_row = patched
        .quantized_weights()
        .row("lm_head.weight", 0)
        .unwrap();
    let group = head_row.row_segments(0).unwrap().next().unwrap();
    let d = i32::from(group.codes[0]) * 127;
    let m = hidden[0];
    let s = group.scales[0];
    assert_eq!((d, m, s), (16129, 262112, 16777216));
    assert_eq!(
        i128::from(d) * i128::from(m) * i128::from(s),
        70_927_432_986_656_768
    );
    let logits = session.logits_for(&hidden).unwrap();
    assert_eq!(logits[0], 262_112);
    assert!(logits[1..].iter().all(|&x| x == 0));
    let mass = softmax(&logits).unwrap();
    assert_eq!(mass.sum(), 3_048_453_276_191);
    assert_eq!(mass.masses()[0], nacre_scorer::P as u32);
    assert!(mass.masses()[1..].iter().all(|&m| m == 19_675_873));
    assert_eq!(log(mass.sum()).unwrap(), 8_742_480_877_636);
    assert_eq!(token_loss(&logits, 0).unwrap(), 34_150_315_928);
    assert_eq!(token_loss(&logits, 1).unwrap(), 51_328_087_960);
    // The pinned old snapshot remains valid when a new one is built.
    assert_eq!(
        genesis
            .score(&[Sequence {
                ids: vec![0, 0],
                first: 1
            }])
            .unwrap(),
        [51_326_602_525]
    );
}

#[test]
#[ignore = "manual full-length release CPU timing"]
fn time_full_tiny_score() {
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let names = weights
        .table()
        .iter()
        .map(|spec| spec.name.clone())
        .collect::<Vec<_>>();
    // Deterministic dense nonzero fixture, with unit normalization gains.
    // Generate binary32 bit patterns directly, without floating arithmetic.
    let mut state = 0x1234_5678u32;
    for name in names {
        let values = weights.tensor_mut(&name).unwrap();
        if name.ends_with("norm.weight") {
            values.fill(f32::from_bits(0x3f80_0000));
        } else {
            for value in values {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                let bits = (state & 0x807f_ffff) | 0x3e00_0000;
                *value = f32::from_bits(bits);
            }
        }
    }
    let start = Instant::now();
    let scorer = Scorer::from_weights(&weights).unwrap();
    let quantize_ms = start.elapsed().as_millis();
    drop(weights);
    let item = Sequence {
        ids: (0..2048).map(|i| (i * 7919 % V) as u32).collect(),
        first: 1,
    };
    let warmup = Sequence {
        ids: item.ids[..2].to_vec(),
        first: 1,
    };
    let _ = scorer.score(&[warmup]).unwrap();
    let tiny_work = WorkCost::new(scorer.config())
        .unwrap()
        .prefix(item.ids.len())
        .unwrap();
    let targets = item.ids.len() - 1;
    let start = Instant::now();
    let loss = scorer.score(&[item]).unwrap()[0];
    let elapsed_ns = start.elapsed().as_nanos();
    let large = WorkCost::new(&Config::nacre()).unwrap();
    let large_warm = 4000 * large.prefix(251).unwrap();
    let large_cold = large.cold(366_742).unwrap();
    println!(
        "quantize_ms={quantize_ms} elapsed_ns={elapsed_ns} targets={targets} loss={loss} tiny_work={tiny_work} nacre_warm_work={large_warm} nacre_cold_work={large_cold}"
    );
}

#[test]
fn incremental_snapshot_matches_clean_rebuild() {
    use nacre_store::{Patch, Point, Release, Store};
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    let path = std::env::temp_dir().join(format!("nacre-requantize-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let scratch = Scratch(path);
    let store = Store::open(&scratch.0).unwrap();
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let source = store.ingest(&weights).unwrap();
    let old = Scorer::from_store(&store, &source).unwrap();
    let mut old_session = old.session().unwrap();
    let before = old_session.push_hidden(0).unwrap();
    for name in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
        weights.tensor_mut(name).unwrap()[0] = 1.0;
    }
    let target = store.ingest(&weights).unwrap();
    let release = |manifest: &nacre_store::Manifest, height: u64| {
        Release::new(
            3,
            0,
            [height as u8; 32],
            Point {
                height,
                model: manifest.model_hash(),
            },
        )
        .unwrap()
    };
    let patch = Patch::build(
        release(&source, 0),
        release(&target, 1),
        &source,
        target.clone(),
    )
    .unwrap();
    let verified = patch.verify(&source, |_, _| Ok(())).unwrap();
    store
        .apply(&verified, |_, _| panic!("already ingested"))
        .unwrap();
    let incremental = old.requantize(&store, &verified).unwrap();
    let full = Scorer::from_weights(&weights).unwrap();
    assert_eq!(
        incremental.quantized_weights().model_hash(),
        target.model_hash()
    );
    let mut rebuilt = 0;
    for entry in target.tensors() {
        let a = old.quantized_weights().blocks(entry.name()).unwrap();
        let b = incremental
            .quantized_weights()
            .blocks(entry.name())
            .unwrap();
        let c = full.quantized_weights().blocks(entry.name()).unwrap();
        for ((a, b), c) in a.iter().zip(b).zip(c) {
            assert_eq!(b.key(), c.key());
            assert_eq!(b.codes(), c.codes());
            assert_eq!(b.scales(), c.scales());
            if a.key() == b.key() {
                assert!(std::ptr::eq(a.codes().as_ptr(), b.codes().as_ptr()));
                assert!(std::ptr::eq(a.scales().as_ptr(), b.scales().as_ptr()));
            } else {
                rebuilt += 1;
                assert!(!std::ptr::eq(a.codes().as_ptr(), b.codes().as_ptr()));
            }
        }
    }
    assert_eq!(rebuilt, 3);
    let job = Sequence {
        ids: vec![0, 0],
        first: 1,
    };
    assert_eq!(
        incremental.score(std::slice::from_ref(&job)).unwrap(),
        full.score(std::slice::from_ref(&job)).unwrap()
    );
    assert_eq!(
        old.score(std::slice::from_ref(&job)).unwrap(),
        [51_326_602_525]
    );
    let mut clean_old = old.session().unwrap();
    assert_eq!(before, clean_old.push_hidden(0).unwrap());
    assert_eq!(
        old_session.push_hidden(0).unwrap(),
        clean_old.push_hidden(0).unwrap()
    );
    assert!(full.requantize(&store, &verified).is_err());
}

struct StoreFixture(std::path::PathBuf, nacre_store::Store);

impl StoreFixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "nacre-production-score-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let store = nacre_store::Store::open(&path).unwrap();
        Self(path, store)
    }

    fn set(
        &self,
        base: &nacre_store::Manifest,
        updates: &[(&str, &[usize], f32)],
    ) -> nacre_store::Manifest {
        use nacre_store::Manifest;
        let mut fields = BTreeMap::new();
        for &(name, coord, value) in updates {
            let tensor = base.tensor(name).unwrap();
            let geometry = tensor.geometry();
            let (j, offset) = geometry
                .locate(geometry.logical_index(coord).unwrap())
                .unwrap();
            let field = fields.entry((name, j)).or_insert_with(|| {
                self.1
                    .read_field(tensor.chunks()[j], geometry.chunk_elements(j).unwrap())
                    .unwrap()
            });
            field[4 * offset..4 * offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        Manifest::build(base.config().clone(), |spec, geometry, j| {
            if let Some(bytes) = fields.get(&(spec.name.as_str(), j)) {
                self.1.put_field(bytes)
            } else {
                let digest = base.tensor(&spec.name).unwrap().chunks()[j];
                assert_eq!(
                    base.fields().get(&digest).copied(),
                    Some(geometry.chunk_elements(j)?),
                );
                Ok(digest)
            }
        })
        .unwrap()
    }

    fn grow(
        &self,
        base: &nacre_store::Manifest,
        change: nacre_store::StructuralChange,
    ) -> nacre_store::Manifest {
        let plan = nacre_store::StructuralPlan::preflight(base, change, u128::MAX).unwrap();
        plan.materialize(
            base,
            |ordinal, j| {
                let tensor = &base.tensors()[ordinal];
                Ok(Arc::from(self.1.read_field(
                    tensor.chunks()[j],
                    tensor.geometry().chunk_elements(j)?,
                )?))
            },
            |bytes| self.1.put_field(&bytes),
        )
        .unwrap()
    }
}

impl Drop for StoreFixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn dense_width_at_and_above_token_limit() {
    let fixture = StoreFixture::new();
    let jobs = [Sequence {
        ids: vec![0, 1, 2],
        first: 1,
    }];
    for width in [1_048_576, 1_048_592] {
        let mut config = Config::nacre();
        config.layers[0].feed_forward = FeedForward::Dense { width };
        let zero = nacre_store::Manifest::zero(config).unwrap();
        let manifest = fixture.set(&zero, &[("norm.weight", &[0], 1.0)]);
        let scorer = Scorer::from_store(&fixture.1, &manifest).unwrap();
        let serial = scorer.score_with_diagnostics(&jobs).unwrap();
        assert_eq!(serial[0].loss, 102_653_205_050, "D={width}");
        for slab in [1, 8] {
            assert_eq!(
                scorer.score_prefill(&jobs, slab).unwrap(),
                serial,
                "D={width}"
            );
        }
    }
}

#[test]
fn production_q_and_o_project_with_grown_kda_axis() {
    let fixture = StoreFixture::new();
    let config = Config::nacre()
        .grown(Some(Block::Main(0)), GrowthAxis::KdaHeads, 16_385)
        .unwrap();
    let manifest = nacre_store::Manifest::zero(config).unwrap();
    let weights = QuantizedWeights::from_store(&fixture.1, &manifest).unwrap();
    for (name, rows, columns) in [
        ("q_proj.weight", 1_048_640, 512),
        ("o_proj.weight", 512, 1_048_640),
    ] {
        let name = format!("layers.0.self_attn.{name}");
        let matrix = weights.matrix(&name).unwrap();
        assert_eq!((matrix.rows, matrix.columns), (rows, columns));
        let input = vec![0; columns];
        let scalar = GroupProjector.project(matrix, &input).unwrap();
        assert_eq!(scalar.values, vec![0; rows]);
        assert_eq!(scalar.saturations, 0);
        assert_eq!(
            GroupProjector.project_batch(matrix, &[&input]).unwrap(),
            [scalar]
        );
    }
}

#[test]
fn vector_verifies_grown_hidden_and_kda_coordinates() {
    let fixture = StoreFixture::new();
    let config = Config::nacre()
        .grown(None, GrowthAxis::Residual, 8_448)
        .unwrap()
        .grown(Some(Block::Main(0)), GrowthAxis::KdaHeads, 257)
        .unwrap()
        .grown(Some(Block::Main(1)), GrowthAxis::KdaChannels, 1_088)
        .unwrap();
    let manifest = nacre_store::Manifest::zero(config).unwrap();
    let scorer = Scorer::from_store(&fixture.1, &manifest).unwrap();
    let probes = [
        (u32::MAX, "embedding", vec![8_192]),
        (u32::MAX, "hidden", vec![8_192]),
        (0, "kda.state", vec![256, 0, 0]),
        (1, "kda.state", vec![0, 1_024, 1_024]),
    ]
    .map(|(layer, path, coordinates)| Probe {
        position: 0,
        layer,
        path: path.into(),
        coordinates,
        negative: false,
        magnitude: 0,
    })
    .to_vec();
    let vector = Vector {
        manifest: manifest.model_hash(),
        job: Case::Sequence(Sequence {
            ids: vec![0, 1],
            first: 1,
        }),
        probes,
        answer: Answer::Loss {
            loss: 51_326_602_525,
        },
    };
    Vector::decode_exact(&vector.encode_to_vec())
        .unwrap()
        .verify(&scorer)
        .unwrap();
    let mut invalid = vector;
    invalid.probes[2].coordinates[0] = 257;
    assert!(invalid.validate_for_config(scorer.config()).is_err());
}

#[test]
fn production_bundle_witness_vectors_probes_and_single_faults() {
    use nacre_scorer::nonlinear::{Coefficients, ProductionInverseRoot};
    let fixture = StoreFixture::new();
    let store = &fixture.1;
    let genesis = nacre_store::Manifest::genesis(Profile::Nacre).unwrap();
    let bundle = ScorerBundle::for_manifest(&genesis).unwrap();
    assert_eq!(bundle, ScorerBundle::production().unwrap());
    assert_eq!(
        hex(bundle.hash()),
        "d31780313d50887a8d548025c54e073dcf69203149cab47113df7ce5322638cd"
    );
    let table = ProductionInverseRoot.encode_to_vec();
    assert_eq!(table.len(), 34);
    assert_eq!(
        hex(bundle.inverse_root_id()),
        "7d855b2f4272f416ccd5ce338552a8b987e86c73d30cc3b31284c9f44088d8ff"
    );
    bundle
        .verify_tables(&Coefficients.encode_to_vec(), &table)
        .unwrap();
    let mut bad = table;
    bad[6] ^= 1;
    assert!(
        bundle
            .verify_tables(&Coefficients.encode_to_vec(), &bad)
            .is_err()
    );
    let bytes = bundle.encode_to_vec();
    assert_eq!(ScorerBundle::decode_exact(&bytes).unwrap(), bundle);
    let mut bad = bytes;
    bad[68] = 1;
    assert!(ScorerBundle::decode_exact(&bad).is_err());

    let scorer = Scorer::from_store(store, &genesis).unwrap();
    let (model_id, vector_id) = score_vector(&scorer, 51_326_602_525);
    assert_eq!(model_id, genesis.model_hash());
    assert_eq!(
        hex(vector_id),
        "97d4362ac1e08377a00fe1caea3693d181ea09378dffbc60a0f61f74d8750183"
    );
    let patched = fixture.set(
        &genesis,
        &[
            ("embed_tokens.weight", &[0, 0], 1.0),
            ("norm.weight", &[0], 1.0),
            ("lm_head.weight", &[0, 0], 1.0),
        ],
    );
    let scorer = Scorer::from_store(store, &patched).unwrap();
    let (model_id, vector_id) = score_vector(&scorer, 0);
    assert_eq!(model_id, patched.model_hash());
    assert_eq!(
        hex(vector_id),
        "6842a24fc52e56dfe7d7279ccf30e4db4794c0ff7bf9f5640c2ead034540e965"
    );
    let probe = |layer, path: &str, coords, magnitude| Probe {
        position: 0,
        layer,
        path: path.into(),
        coordinates: coords,
        negative: false,
        magnitude,
    };
    let mut vector = Vector {
        manifest: model_id,
        job: Case::Sequence(Sequence {
            ids: vec![0, 1],
            first: 1,
        }),
        probes: vec![
            probe(u32::MAX, "embedding", vec![0], 65_536),
            probe(u32::MAX, "hidden", vec![0], 1_478_983),
            probe(u32::MAX, "logit", vec![0], 1_478_983),
            probe(0, "attn.mix", vec![3, 1], 268_435_188),
            probe(0, "kda.state", vec![7, 63, 63], 0),
            probe(3, "router.id", vec![7], 7),
            probe(3, "router.weight", vec![0], 335_544_320),
            probe(u32::MAX, "sum", vec![], 1_073_741_824),
            probe(u32::MAX, "nll", vec![], 96_926_629_888),
        ],
        answer: Answer::Loss {
            loss: 96_926_629_888,
        },
    };
    vector.verify(&scorer).unwrap();
    vector.probes[4].coordinates[1] = 64;
    assert!(vector.verify(&scorer).is_err());
    vector.probes[4].coordinates[1] = 63;
    vector.probes[1].magnitude += 1;
    assert!(matches!(
        vector.verify(&scorer),
        Err(nacre_scorer::Error::ProbeMismatch { index: 1 })
    ));
    let invalid = fixture.set(
        &patched,
        &[("mtp.enorm.weight", &[0], f32::from_bits(0x4180_0001))],
    );
    let failure = Vector {
        manifest: invalid.model_hash(),
        probes: Vec::new(),
        job: vector.job,
        answer: Answer::Failure(Failure::InvalidWeight),
    };
    failure.verify_from_store(store, &invalid).unwrap();
}

#[test]
fn every_production_growth_axis_preserves_dense_mixed_logits_and_draft() {
    use GrowthAxis::*;
    use nacre_store::{Manifest, StructuralChange::Grow};
    let fixture = StoreFixture::new();
    let genesis = Manifest::genesis(Profile::Nacre).unwrap();
    let mut config = genesis.config().clone();
    let FeedForward::Moe { slots, .. } = &mut config.layers[3].feed_forward else {
        unreachable!()
    };
    slots[1].enabled = false;
    slots[31].id = 288;
    let genesis = Manifest::zero(config).unwrap();
    let mut data = vec![
        ("norm.weight", &[0][..], 1.0),
        ("norm.weight", &[63], 0.75),
        ("norm.weight", &[511], 1.25),
        ("lm_head.weight", &[0, 0], 1.0),
        ("lm_head.weight", &[0, 63], 0.5),
        ("lm_head.weight", &[0, 511], -0.75),
        ("layers.0.hc_attn_base", &[0], 0.5),
        ("layers.0.hc_ffn_base", &[4], 0.25),
        ("layers.0.hc_attn_fn", &[0, 511], 0.125),
        ("layers.0.hc_attn_fn", &[8, 1023], -0.25),
        ("layers.0.hc_attn_scale", &[0], 1.0),
        ("layers.0.hc_attn_scale", &[2], 1.0),
        ("layers.0.input_layernorm.weight", &[0], 1.0),
        ("layers.0.input_layernorm.weight", &[511], 1.0),
        ("layers.0.post_attention_layernorm.weight", &[0], 1.0),
        ("layers.0.mlp.gate_proj.weight", &[1535, 0], 0.25),
        ("layers.0.mlp.up_proj.weight", &[1535, 0], -0.25),
        ("layers.0.mlp.down_proj.weight", &[511, 1535], 0.5),
        ("layers.0.self_attn.q_proj.weight", &[511, 0], 1.0),
        ("layers.0.self_attn.k_proj.weight", &[511, 0], 1.0),
        ("layers.0.self_attn.v_proj.weight", &[511, 511], 1.0),
        ("layers.0.self_attn.q_conv1d.weight", &[511, 0, 3], 1.0),
        ("layers.0.self_attn.k_conv1d.weight", &[511, 0, 3], 1.0),
        ("layers.0.self_attn.v_conv1d.weight", &[511, 0, 2], -0.5),
        ("layers.0.self_attn.v_conv1d.weight", &[511, 0, 3], 1.0),
        ("layers.0.self_attn.o_norm.weight", &[63], 1.0),
        ("layers.0.self_attn.o_proj.weight", &[0, 511], 1.0),
        ("layers.3.input_layernorm.weight", &[0], 1.0),
        ("layers.3.self_attn.q_a_proj.weight", &[255, 0], 1.0),
        ("layers.3.self_attn.q_a_layernorm.weight", &[255], 1.0),
        ("layers.3.self_attn.q_b_proj.weight", &[511, 255], 1.0),
        (
            "layers.3.self_attn.kv_a_proj_with_mqa.weight",
            &[127, 0],
            1.0,
        ),
        ("layers.3.self_attn.kv_a_layernorm.weight", &[127], 1.0),
        ("layers.3.self_attn.kv_b_proj.weight", &[895, 127], 1.0),
        ("layers.3.self_attn.kv_b_proj.weight", &[1023, 127], 1.0),
        ("layers.3.self_attn.indexer.wq_b.weight", &[255, 255], 1.0),
        ("layers.3.self_attn.indexer.wk.weight", &[63, 0], 1.0),
        ("layers.3.self_attn.indexer.k_norm.weight", &[63], 1.0),
        (
            "layers.3.self_attn.indexer.weights_proj.weight",
            &[3, 0],
            1.0,
        ),
        (
            "layers.3.self_attn.indexer.index_kpool_compress_ape",
            &[3, 63],
            -2.0,
        ),
        ("layers.3.self_attn.o_proj.weight", &[0, 511], 1.0),
        ("layers.3.mlp.gate.e_score_correction_bias", &[31], 2.0),
        ("mtp.enorm.weight", &[0], 1.0),
        ("mtp.hnorm.weight", &[0], 1.0),
        ("mtp.eh_proj.weight", &[0, 0], 0.5),
        ("mtp.eh_proj.weight", &[511, 512], -0.5),
        ("mtp.shared_head.norm.weight", &[0], 1.0),
        ("mtp.shared_head.norm.weight", &[511], 1.0),
    ];
    let coordinates = [
        [0, 0],
        [1, 0],
        [2, 0],
        [3, 0],
        [0, 511],
        [1, 511],
        [2, 511],
        [3, 511],
    ];
    for (index, coordinate) in coordinates.iter().enumerate() {
        data.push((
            "embed_tokens.weight",
            coordinate,
            (index as f32 - 3.5) * 0.25,
        ));
    }
    let endpoint = |manifest: &Manifest| {
        let scorer = Scorer::from_store(&fixture.1, manifest).unwrap();
        let mut main = scorer.session().unwrap();
        let mut draft = scorer.draft_session();
        let mut logits = Vec::new();
        let mut drafts = Vec::new();
        let tokens = [0, 1, 2, 3, 1];
        for (t, id) in tokens.into_iter().enumerate() {
            let hidden = main.push_hidden(id).unwrap();
            logits.push(main.logits_for(&hidden).unwrap());
            if let Some(&next) = tokens.get(t + 1) {
                drafts.push(draft.push(&hidden, next).unwrap());
            }
        }
        assert!(logits.iter().any(|row| row[0] != 0));
        assert!(drafts.iter().any(|row| row[0] != 0));
        assert_ne!(logits[0], logits[1]);
        (logits, drafts)
    };
    let seeded = fixture.set(&genesis, &data);
    let mut grown = fixture.grow(&seeded, Grow(Residual, None, 768));
    assert_eq!(endpoint(&grown), endpoint(&seeded), "global H");
    grown = fixture.set(
        &grown,
        &[
            ("embed_tokens.weight", &[0, 512], 0.75),
            ("embed_tokens.weight", &[1, 767], -1.0),
            ("norm.weight", &[512], 1.0),
            ("norm.weight", &[767], 1.0),
            ("lm_head.weight", &[1, 512], 1.0),
            ("lm_head.weight", &[1, 767], -1.0),
        ],
    );
    let expected = endpoint(&grown);
    assert!(
        expected.0.iter().any(|row| row[1] != 0),
        "live high residual channel"
    );
    for (block, axis, to) in [
        (Block::Main(0), BlockWidth, 768),
        (Block::Main(0), KdaHeads, 9),
        (Block::Main(0), KdaChannels, 128),
        (Block::Main(3), MlaHeads, 5),
        (Block::Main(3), KeyChannels, 192),
        (Block::Main(3), ValueChannels, 192),
        (Block::Main(3), QueryRank, 320),
        (Block::Main(3), KvRank, 192),
        (Block::Main(3), IndexHeads, 5),
        (Block::Main(3), IndexChannels, 128),
        (Block::Mtp, BlockWidth, 768),
    ] {
        grown = fixture.grow(&grown, Grow(axis, Some(block), to));
        assert_eq!(endpoint(&grown), expected, "{block:?} {axis:?}");
    }
}

#[test]
fn tiny_hidden_and_head_clamp_match_reference() {
    use nacre_store::Manifest;

    let fixture = StoreFixture::new();
    let base = Manifest::zero(Config::nacre_tiny()).unwrap();
    let hidden = fixture.set(
        &base,
        &[
            ("embed_tokens.weight", &[0, 0], 1.0),
            ("norm.weight", &[0], 1.0),
            ("layers.0.post_attention_layernorm.weight", &[0], 1.0),
            ("layers.0.mlp.gate_proj.weight", &[0, 0], 1.0),
            ("layers.0.mlp.up_proj.weight", &[0, 0], 1.0),
            ("layers.0.mlp.down_proj.weight", &[0, 0], 1.0),
        ],
    );
    let scorer = Scorer::from_store(&fixture.1, &hidden).unwrap();
    let mut expected = vec![0; base.config().h];
    expected[0] = 262_144;
    assert_eq!(scorer.session().unwrap().push_hidden(0).unwrap(), expected);

    let clamped = fixture.set(
        &base,
        &[
            ("embed_tokens.weight", &[0, 0], 1.0),
            ("norm.weight", &[0], 16.0),
            ("lm_head.weight", &[0, 0], 16.0),
        ],
    );
    let scorer = Scorer::from_store(&fixture.1, &clamped).unwrap();
    let scored = scorer
        .score_with_diagnostics(&[Sequence {
            ids: vec![0; 3],
            first: 2,
        }])
        .unwrap();
    assert_eq!(scored[0].saturations.head.count(), 1);
}

#[test]
fn sparse_and_kda_clamps_match_reference() {
    use nacre_store::Manifest;

    let fixture = StoreFixture::new();
    let base = Manifest::zero(Config::nacre()).unwrap();
    let sparse = fixture.set(
        &base,
        &[
            ("embed_tokens.weight", &[0, 0], 1.0),
            ("layers.3.input_layernorm.weight", &[0], 1.0),
            ("layers.3.self_attn.q_a_proj.weight", &[0, 0], 1.0),
            ("layers.3.self_attn.q_a_layernorm.weight", &[0], 1.0),
            ("layers.3.self_attn.indexer.wq_b.weight", &[0, 0], 12.0),
            ("layers.3.self_attn.indexer.k_norm.bias", &[0], 16.0),
        ],
    );
    let scorer = Scorer::from_store(&fixture.1, &sparse).unwrap();
    let scored = scorer
        .score_with_diagnostics(&[Sequence {
            ids: vec![0; 5],
            first: 1,
        }])
        .unwrap();
    assert_eq!(scored[0].loss, 205_306_410_100);
    assert_eq!(scored[0].saturations.sparse.count(), 1);

    let kda = fixture.set(
        &base,
        &[
            ("embed_tokens.weight", &[0, 0], 1.0),
            ("layers.0.input_layernorm.weight", &[0], 1.0),
            ("layers.0.self_attn.q_proj.weight", &[0, 0], 16.0),
        ],
    );
    let scorer = Scorer::from_store(&fixture.1, &kda).unwrap();
    let scored = scorer
        .score_with_diagnostics(&[Sequence {
            ids: vec![0; 2],
            first: 1,
        }])
        .unwrap();
    assert_eq!(scored[0].saturations.kda.count(), 1);
}

#[test]
fn format_two_kv_cache_keys_include_packed_segments() {
    use nacre_store::{Manifest, Patch, Point, Release};
    let fixture = StoreFixture::new();
    let config = Config::nacre();
    let name = "layers.3.self_attn.kv_b_proj.weight";
    let old = Manifest::zero(
        config
            .grown(Some(Block::Main(3)), GrowthAxis::KeyChannels, 192)
            .unwrap(),
    )
    .unwrap();
    let old = fixture.set(&old, &[(name, &[191, 63], 0.75), (name, &[192, 64], -0.5)]);
    let new = Manifest::zero(
        config
            .grown(Some(Block::Main(3)), GrowthAxis::ValueChannels, 192)
            .unwrap(),
    )
    .unwrap();
    let new = fixture.set(&new, &[(name, &[191, 63], 0.75), (name, &[192, 64], -0.5)]);
    assert_eq!(old.tensor(name), new.tensor(name));
    let release = |manifest: &Manifest, height: u64| {
        Release::new(
            3,
            0,
            [height as u8; 32],
            Point {
                height,
                model: manifest.model_hash(),
            },
        )
        .unwrap()
    };
    let patch = Patch::build(release(&old, 0), release(&new, 1), &old, new.clone()).unwrap();
    let checked = patch.verify(&old, |_, _| Ok(())).unwrap();
    let old = QuantizedWeights::from_store(&fixture.1, &old).unwrap();
    let updated = old.requantize(&fixture.1, &checked).unwrap();
    let clean = QuantizedWeights::from_store(&fixture.1, &new).unwrap();
    let before = &old.blocks(name).unwrap()[0];
    let after = &updated.blocks(name).unwrap()[0];
    assert_eq!(before.key().digest, after.key().digest);
    assert_ne!(before.key().packed_axis, after.key().packed_axis);
    assert_eq!(after.key(), clean.blocks(name).unwrap()[0].key());
    assert_eq!(after.codes(), clean.blocks(name).unwrap()[0].codes());
    assert_eq!(after.scales(), clean.blocks(name).unwrap()[0].scales());
    assert_ne!(before.codes().as_ptr(), after.codes().as_ptr());
    for name in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
        let before = &old.blocks(name).unwrap()[0];
        let after = &updated.blocks(name).unwrap()[0];
        assert_eq!(before.key(), after.key());
        assert_eq!(before.codes().as_ptr(), after.codes().as_ptr());
    }
}

#[test]
fn python_format2_scorer_vectors_and_causal_check_prices() {
    use nacre_scorer::cost::{WorkItem, packed_bytes};
    use nacre_store::{Chunk, Manifest, Store};
    use std::{fs, path::PathBuf};

    let dir = std::env::var_os("NACRE_FORMAT2_FIXTURES").map_or_else(
        || {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../reference/py/tests/fixtures/format2")
        },
        PathBuf::from,
    );
    let read = |name: &str| fs::read(dir.join(name)).unwrap();
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    let path =
        std::env::temp_dir().join(format!("nacre-d21-score-fixtures-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let scratch = Scratch(path);
    let store = Store::open(&scratch.0).unwrap();
    for length in [2048, 262144] {
        let mut bytes = vec![0; length];
        bytes[..4].copy_from_slice(&1f32.to_le_bytes());
        store.put_field(&bytes).unwrap();
    }
    for entry in fs::read_dir(&dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let name = name.to_str().unwrap();
        if name.starts_with("d21.field.") || matches!(name, "allocate.chunk.nbe" | "grow.chunk.nbe")
        {
            let field = Chunk::decode(&read(name)).unwrap();
            assert_eq!(store.put_field(field.data()).unwrap(), field.digest());
        }
    }
    for (model, jobs) in [
        ("before", &["before.loss"][..]),
        ("grown", &["grown.choice"]),
        ("changed", &["changed.loss", "changed.generation"]),
        ("d21.prepare", &["d21.live.loss"]),
        ("d21.rebase", &["d21.rebase.loss", "d21.rebase.generation"]),
    ] {
        let manifest = Manifest::decode(&read(&format!("{model}.manifest.nbe"))).unwrap();
        let scorer = Scorer::from_store(&store, &manifest).unwrap();
        for job in jobs {
            let raw = read(&format!("{job}.nbe"));
            let vector = Vector::decode_exact(&raw).unwrap();
            assert_eq!(vector.encode_to_vec(), raw);
            vector.verify(&scorer).unwrap();
            if let (
                Case::Generate {
                    prompt,
                    mode,
                    limit,
                },
                Answer::Generation(answer),
            ) = (&vector.job, &vector.answer)
            {
                scorer
                    .verify_generation(prompt, *limit, *mode, answer)
                    .unwrap();
                let mut incorrect = answer.clone();
                incorrect.ids[0] = (incorrect.ids[0] + 1) % V as u32;
                assert!(
                    scorer
                        .verify_generation(prompt, *limit, *mode, &incorrect)
                        .is_err()
                );
                let mut incorrect = answer.clone();
                incorrect.reason = match answer.reason {
                    nacre_scorer::Reason::Length => nacre_scorer::Reason::Stop,
                    nacre_scorer::Reason::Stop => nacre_scorer::Reason::Length,
                };
                assert!(
                    scorer
                        .verify_generation(prompt, *limit, *mode, &incorrect)
                        .is_err()
                );
            }
            println!("{job}: canonical vector and forward result match");
        }
        if model == "d21.prepare" {
            let input = read("d21.guard.input.nbe");
            let mut reader = nacre_codec::Reader::new(&input);
            let prompt = nacre_codec::List::<u32, 8192>::decode(&mut reader).unwrap();
            let history = |name| nacre_scorer::Generation {
                ids: nacre_codec::List::<u32, 64>::decode_exact(&read(name))
                    .unwrap()
                    .as_slice()
                    .to_vec(),
                reason: nacre_scorer::Reason::Length,
            };
            let original = history("d21.guard.history.nbe");
            let forged = history("d21.guard.forged.nbe");
            scorer
                .verify_generation(prompt.as_slice(), 64, Mode::Greedy, &original)
                .unwrap();
            assert_eq!(original.ids[1..], forged.ids[1..]);
            assert!(
                scorer
                    .verify_generation(prompt.as_slice(), 64, Mode::Greedy, &forged)
                    .is_err()
            );
            println!("d21.guard: verified causal history and rejected forged first token");
        }
        if model == "d21.rebase" {
            let config = manifest.config();
            let work = WorkCost::new(config).unwrap();
            let packed = packed_bytes(config).unwrap();
            assert_eq!(packed, 310_171_504);
            assert_eq!(config.worst_panel_work().unwrap(), 127_012_198_832_128);
            assert_eq!(config.service_work().unwrap(), 12_001_806_803_160);
            assert_eq!(
                work.check_endpoint([30, 2, 16, 1], packed, 500).unwrap(),
                4_720_649_246_400
            );
            for (input, expected) in [(256, 222_610_569_920), (8192, 1_965_135_063_744)] {
                assert_eq!(
                    work.check_cost(
                        [WorkItem::Generation {
                            input_allowance: input,
                            output_allowance: 64
                        }],
                        packed,
                        500
                    )
                    .unwrap(),
                    expected
                );
            }
            assert_eq!(
                work.check_cost([WorkItem::Loss { length: 32767 }], packed, 500)
                    .unwrap(),
                7_478_502_246_296
            );
        }
    }
}

#[test]
fn dense_layout_and_wire_footprints() {
    use nacre_scorer::cost::packed_bytes;
    use nacre_store::{Layout, ShapeMap};
    let start = Config::nacre();
    let mut ten = Config::nacre();
    ten.h = 2048;
    ten.n = 45;
    ten.layers = (0..ten.n).map(|i| ten.initial_layer(i)).collect();
    ten.mtp.h = ten.h;
    for block in ten.layers.iter_mut().chain([&mut ten.mtp]) {
        block.shape = match block.shape {
            AttentionShape::Linear { .. } => AttentionShape::Linear { b: 32, c: 128 },
            AttentionShape::Sparse { .. } => AttentionShape::Sparse {
                a: 16,
                u: 256,
                w: 256,
                q: 768,
                k: 512,
                j: 8,
                i: 128,
            },
        };
        match &mut block.feed_forward {
            FeedForward::Dense { width } => *width = 6144,
            FeedForward::Moe { width, .. } => *width = 896,
        }
    }
    let mut release = Config::nacre();
    release.h = 4096;
    release.n = 45;
    release.layers = (0..release.n).map(|i| release.initial_layer(i)).collect();
    release.mtp.h = release.h;
    for block in release.layers.iter_mut().chain([&mut release.mtp]) {
        block.shape = match block.shape {
            AttentionShape::Linear { .. } => AttentionShape::Linear { b: 64, c: 128 },
            AttentionShape::Sparse { .. } => AttentionShape::Sparse {
                a: 64,
                u: 256,
                w: 256,
                q: 1536,
                k: 512,
                j: 32,
                i: 128,
            },
        };
        match &mut block.feed_forward {
            FeedForward::Dense { width } => *width = 12288,
            FeedForward::Moe { width, slots } => {
                *width = 2048;
                *slots = (0..288)
                    .map(|id| nacre_model::ExpertSlot { id, enabled: true })
                    .collect();
            }
        }
    }
    let size_of_count = |n: u128| u128::from((u128::BITS - n.leading_zeros()).max(1).div_ceil(7));
    for (config, (tensors, positions, manifest, packed, count, declaration, payload)) in [
        (
            start,
            (1810, 8666, 366742, 607627264, 2678, 98144, 2199737025u128),
        ),
        (
            ten,
            (
                5399,
                153498,
                5183300,
                11147646102,
                8065,
                296209,
                40091805241,
            ),
        ),
        (
            release,
            (
                38423,
                4894921,
                158710725,
                360387155158,
                63105,
                2354706,
                1283039656447,
            ),
        ),
    ] {
        assert_eq!(packed_bytes(&config).unwrap(), packed);
        if config.h == 4096 {
            let panel = config.worst_panel_work().unwrap();
            let service = config.service_work().unwrap();
            assert_eq!(service, 5_840_009_595_110_594);
            assert_eq!(2 * panel + (1 << 30) + service, 36_016_135_873_782_466);
            assert_eq!(
                2 * panel + positions as u128 * (1 << 30),
                35_432_006_607_805_952
            );
        }
        let shape = ShapeMap::new(config).unwrap();
        assert_eq!(shape.stats().tensors, tensors);
        assert_eq!(shape.stats().chunk_references, positions);
        assert_eq!(shape.stats().encoded_bytes, manifest);
        let mut uses = 0;
        let mut declaration_bytes = 12;
        let mut payload_bytes = 51;
        for (name, geometry) in shape.geometries() {
            let router = name.ends_with(".mlp.gate.weight")
                || name.ends_with(".mlp.gate.e_score_correction_bias");
            let slot = router || name.contains(".mlp.experts.");
            let entries = if router {
                geometry.shape()[0] as u128
            } else {
                1
            };
            let cells = geometry.elements() / entries;
            let region = 10 + 4 * u128::from(slot) + 8 * geometry.shape().len() as u128;
            uses += entries;
            declaration_bytes += entries * (9 + region);
            payload_bytes += entries * (1 + region + size_of_count(cells) + 4 * cells);
        }
        assert_eq!(uses, count);
        assert_eq!(declaration_bytes + size_of_count(uses), declaration);
        assert_eq!(payload_bytes + size_of_count(uses), payload);
    }
}

#[test]
fn d21b_active_nonzero_counts_router_flags_and_eight_smallest_experts() {
    use nacre_store::{Manifest, StructuralChange};
    let fixture = StoreFixture::new();
    let mut config = Config::nacre_tiny();
    let FeedForward::Moe { slots, .. } = &mut config.layers[1].feed_forward else {
        panic!()
    };
    slots[0].enabled = false;
    let zero = Manifest::zero(config).unwrap();
    let mut values = vec![
        ("embed_tokens.weight".into(), vec![0, 0], 1.0),
        ("lm_head.weight".into(), vec![0, 0], 1.0),
        ("lm_head.weight".into(), vec![0, 1], 1.0 / 256.0),
        ("norm.weight".into(), vec![0], 128.0 / 16_777_216.0),
        ("norm.weight".into(), vec![1], 129.0 / 16_777_216.0),
        ("mtp.enorm.weight".into(), vec![0], 16.0),
        (
            "layers.1.mlp.shared_experts.gate_proj.weight".into(),
            vec![0, 0],
            1.0,
        ),
    ];
    for id in 0..12 {
        values.push(("layers.1.mlp.gate.weight".into(), vec![id, 0], 1.0));
        for col in 0..=id {
            values.push((
                format!("layers.1.mlp.experts.{id}.gate_proj.weight"),
                vec![0, col],
                1.0,
            ));
        }
    }
    let updates = values
        .iter()
        .map(|(name, axes, val)| (name.as_str(), axes.as_slice(), *val))
        .collect::<Vec<_>>();
    let before = fixture.set(&zero, &updates);
    let after = fixture.grow(&before, StructuralChange::Enable(Block::Main(1), 0));
    for (manifest, expected) in [(&before, 58), (&after, 51)] {
        let weights = QuantizedWeights::from_store(&fixture.1, manifest).unwrap();
        assert_eq!(weights.active_nonzero_coefficients(), expected);
        assert_eq!(weights.active_nonzero_coefficients(), expected);
    }
    println!(
        "routed flags before={} after={} counts=58,51",
        hex(before.model_hash()),
        hex(after.model_hash())
    );
}

#[test]
fn d21b_definitions_identify_cache_keys_and_quantization_measurements() {
    use nacre_scorer::ScorerDefinitions;
    let fixture = StoreFixture::new();
    let zero = nacre_store::Manifest::zero(Config::nacre_tiny()).unwrap();
    let base = fixture.set(&zero, &[("norm.weight", &[0], 1.0)]);
    let (active, measured) =
        QuantizedWeights::from_store_measured(&fixture.1, &base, ScorerDefinitions::CURRENT)
            .unwrap();
    let archived = QuantizedWeights::from_store_with_definitions(
        &fixture.1,
        &base,
        ScorerDefinitions::FILES_3_4_4,
    )
    .unwrap();
    assert_eq!(active.model_hash(), archived.model_hash());
    let current = active.blocks("norm.weight").unwrap()[0].key();
    let previous = archived.blocks("norm.weight").unwrap()[0].key();
    assert_eq!(current.definitions.selectors(), [3, 5, 6]);
    let d21b = QuantizedWeights::from_store_with_definitions(
        &fixture.1,
        &base,
        ScorerDefinitions::FILES_3_5_5,
    )
    .unwrap();
    let d21b = d21b.blocks("norm.weight").unwrap()[0].key();
    assert_eq!(d21b.definitions.selectors(), [3, 5, 5]);
    assert_eq!(current.digest, d21b.digest);
    assert_ne!(current, d21b);
    assert_eq!(previous.definitions.selectors(), [3, 4, 4]);
    assert_eq!(current.digest, previous.digest);
    assert_ne!(current, previous);
    assert_eq!(
        (measured.raw_field_bytes, measured.peak_raw_field_bytes),
        (64, 64)
    );
    assert_eq!(
        measured.packed_bytes,
        nacre_scorer::cost::packed_bytes(base.config()).unwrap()
    );
    assert!(measured.resident_weight_bytes < measured.packed_bytes);
    let legacy = nacre_store::Manifest::zero(Config::nacre_historical()).unwrap();
    assert!(
        QuantizedWeights::from_store_with_definitions(
            &fixture.1,
            &legacy,
            ScorerDefinitions::CURRENT
        )
        .is_err()
    );
    println!(
        "definition vector model={} field={} packed={} resident={} read=64",
        hex(base.model_hash()),
        hex(current.digest),
        measured.packed_bytes,
        measured.resident_weight_bytes
    );
}
