//! Disposable arithmetic fixtures. Never contribution, training or exam data.

use candle_core::Var;
use nacre_model::{ActivationValues, Block, Config, ExpertSlot, FeedForward, Weights};
use nacre_store::{Manifest, Region, Span};
use nacre_work::{ApproximateRegion, Error, Limits, ReplayMetadata, Result, StepContext, Tensor};

fn region(weights: &Weights, name: &str, slot: Option<u32>, axes: &[(u32, u32)]) -> Region {
    Region {
        tensor_id: weights
            .table()
            .iter()
            .position(|spec| spec.name == name)
            .unwrap() as u64,
        slot,
        axes: axes.iter().map(|&(lo, hi)| Span { lo, hi }).collect(),
    }
}

fn settings(region: Region) -> ReplayMetadata {
    ReplayMetadata {
        region,
        seed: [0; 32],
        steps: 4,
        learning_rate: 0.05,
        limits: Limits {
            region_cells: 128,
            graph_nodes: 128,
            graph_elements: 4096,
        },
        objective_settings: Vec::new(),
    }
}

fn bits(weights: &Weights) -> Vec<Vec<u32>> {
    weights
        .tensors()
        .iter()
        .map(|row| row.iter().map(|value| value.to_bits()).collect())
        .collect()
}

#[test]
fn tiny_head_gradient_matches_scalar_finite_differences_and_writes_only_rectangle() {
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let h = weights.config().h;
    weights.tensor_mut("norm.weight").unwrap().fill(1.0);
    for (i, value) in weights.tensor_mut("embed_tokens.weight").unwrap()[h..2 * h]
        .iter_mut()
        .enumerate()
    {
        *value = (i as f32 - 6.0) / 8.0;
    }
    let head = weights.tensor_mut("lm_head.weight").unwrap();
    for (i, value) in head[2 * h..4 * h].iter_mut().enumerate() {
        *value = (i as f32 - 9.0) / 32.0;
    }
    // These are outside the region, including a signed zero and subnormal.
    head[0] = -0.0;
    head[1] = f32::from_bits(1);
    weights.tensor_mut("mtp.enorm.weight").unwrap()[0] = -0.0;
    let destination = region(&weights, "lm_head.weight", None, &[(2, 4), (3, 6)]);
    let before = bits(&weights);

    let mut activation = Vec::new();
    let hidden = weights
        .forward_hidden_with_hook(&[1], false, |event| {
            if event.scope == "main" && event.name == "hidden" && event.position == 0 {
                let ActivationValues::Floats(values) = event.values else {
                    unreachable!()
                };
                activation.extend_from_slice(values);
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(activation, hidden.main[0]);
    let head = weights.tensor("lm_head.weight").unwrap();
    let mut frozen = [0.0f32; 2];
    for (i, offset) in frozen.iter_mut().enumerate() {
        let row = &head[(2 + i) * h..(3 + i) * h];
        for (j, (&weight, &x)) in row.iter().zip(&activation).enumerate() {
            if !(3..6).contains(&j) {
                *offset += weight * x;
            }
        }
    }
    let target = [0.25f32, -0.5];
    let objective = |parameter: &Tensor, context: &mut StepContext<'_>| -> Result<Tensor> {
        let x = context.constant(&activation[3..6], &[3, 1])?;
        let frozen = context.constant(&frozen, &[2, 1])?;
        let target = context.constant(&target, &[2, 1])?;
        let prediction = parameter.matmul(&x)?.add(&frozen)?;
        Ok(prediction.sub(&target)?.sqr()?.sum_all()?)
    };
    let metadata = settings(destination.clone());
    let work = ApproximateRegion::open(&weights, metadata.clone()).unwrap();
    assert_eq!(work.shape(), [2, 3]);
    let gradient = work.gradient(objective).unwrap();

    // Independent scalar-reference loss over the original whole head rows.
    let scalar_loss = |weights: &Weights| {
        let logits = weights.logits_for(&activation).unwrap();
        logits[2..4]
            .iter()
            .zip(target)
            .map(|(&logit, target)| (f64::from(logit) - f64::from(target)).powi(2))
            .sum::<f64>()
    };
    let baseline = scalar_loss(&weights);
    assert!((f64::from(gradient.loss) - baseline).abs() < 1e-5);
    let mut indices = Vec::new();
    for row in 2..4 {
        for column in 3..6 {
            indices.push(row * h + column);
        }
    }
    let epsilon = 1e-3f32;
    for (&index, &analytic) in indices.iter().zip(&gradient.values) {
        let original = weights.tensor("lm_head.weight").unwrap()[index];
        let plus = original + epsilon;
        let minus = original - epsilon;
        weights.tensor_mut("lm_head.weight").unwrap()[index] = plus;
        let high = scalar_loss(&weights);
        weights.tensor_mut("lm_head.weight").unwrap()[index] = minus;
        let low = scalar_loss(&weights);
        weights.tensor_mut("lm_head.weight").unwrap()[index] = original;
        let numerical = (high - low) / (f64::from(plus) - f64::from(minus));
        assert!(
            (f64::from(analytic) - numerical).abs() < 2e-3,
            "{analytic} vs {numerical}"
        );
    }

    let candidate = work.optimize(objective).unwrap();
    assert_eq!(candidate.metadata(), &metadata);
    assert_eq!(bits(&weights), before);
    candidate.apply_to_scratch(&mut weights).unwrap();
    let mut changed = 0;
    for (ordinal, (tensor, original)) in weights.tensors().iter().zip(&before).enumerate() {
        for (index, (&value, &old)) in tensor.iter().zip(original).enumerate() {
            let authorized = ordinal == destination.tensor_id as usize && indices.contains(&index);
            if !authorized {
                assert_eq!(
                    value.to_bits(),
                    old,
                    "changed byte outside region at {ordinal}/{index}"
                );
            } else {
                let local = indices.iter().position(|&i| i == index).unwrap();
                assert_eq!(value.to_bits(), candidate.values()[local].to_bits());
                changed += usize::from(value.to_bits() != old);
            }
        }
    }
    assert!(changed > 0);
    assert!(scalar_loss(&weights) < baseline);
    let applied = bits(&weights);
    assert!(candidate.apply_to_scratch(&mut weights).is_err());
    assert_eq!(bits(&weights), applied);
}

#[test]
fn seed_settings_and_step_order_replay_exactly() {
    let weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let mut metadata = settings(region(&weights, "norm.weight", None, &[(4, 8)]));
    metadata.seed = [0x2a; 32];
    metadata.objective_settings = vec![3];
    let encoded = metadata.encode_settings().unwrap();
    let mut archived = encoded.clone();
    archived[..2].copy_from_slice(&1u16.to_le_bytes());
    archived.drain(6..10);
    assert_eq!(
        ReplayMetadata::decode_settings(&archived).unwrap(),
        metadata
    );
    let decoded = ReplayMetadata::decode_settings(&encoded).unwrap();
    assert_eq!(decoded, metadata);
    assert_eq!(decoded.encode_settings().unwrap(), encoded);
    assert!(ReplayMetadata::decode_settings(&encoded[..encoded.len() - 1]).is_err());
    let mut trailing = encoded;
    trailing.push(0);
    assert!(ReplayMetadata::decode_settings(&trailing).is_err());

    let objective = |parameter: &Tensor, context: &mut StepContext<'_>| -> Result<Tensor> {
        let mut target = [0.0; 4];
        for value in &mut target {
            *value = context.random.uniform_f32()?
                + f32::from(context.objective_settings[0])
                + context.step as f32;
        }
        let target = context.constant(&target, &[4])?;
        Ok(parameter.sub(&target)?.sqr()?.sum_all()?)
    };
    let first = ApproximateRegion::open(&weights, metadata.clone()).unwrap();
    let replay = ApproximateRegion::open(&weights, decoded).unwrap();
    let words = |values: &[f32]| {
        values
            .iter()
            .map(|value| value.to_bits())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        words(first.optimize(objective).unwrap().values()),
        words(replay.optimize(objective).unwrap().values())
    );
    assert_eq!(
        words(first.optimize(objective).unwrap().values()),
        words(first.optimize(objective).unwrap().values())
    );
    let baseline = words(first.optimize(objective).unwrap().values());
    metadata.seed[31] ^= 1;
    let changed = ApproximateRegion::open(&weights, metadata.clone()).unwrap();
    assert_ne!(
        baseline,
        words(changed.optimize(objective).unwrap().values())
    );
    metadata.seed = [0; 32];
    let unseeded = ApproximateRegion::open(&weights, metadata).unwrap();
    assert!(matches!(
        unseeded.optimize(objective),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn binding_limits_invalid_objectives_and_failed_steps_leave_model_unchanged() {
    let mut config = Config::nacre_tiny();
    let FeedForward::Moe { slots, .. } = &mut config.layers[1].feed_forward else {
        unreachable!()
    };
    slots[11] = ExpertSlot {
        id: 900,
        enabled: true,
    };
    let mut weights = Weights::zero(config).unwrap();
    let destination = region(
        &weights,
        "layers.1.mlp.gate.weight",
        Some(900),
        &[(11, 12), (1, 4)],
    );
    let manifest = Manifest::zero(weights.config().clone()).unwrap();
    assert_eq!(
        destination.resolve_weights(&weights).unwrap(),
        destination.resolve(&manifest).unwrap()
    );
    let before = bits(&weights);
    let metadata = settings(destination);
    let work = ApproximateRegion::open(&weights, metadata.clone()).unwrap();
    let foreign = Var::from_slice(&[1.0f32; 3], (1, 3), &nacre_work::Device::Cpu).unwrap();
    assert!(matches!(
        work.gradient(|parameter, _| Ok(parameter.add(foreign.as_tensor())?.sum_all()?)),
        Err(Error::Invalid("gradient outside declared region"))
    ));
    assert!(work.gradient(|p, _| Ok(p.clone())).is_err());
    assert!(
        work.gradient(|_, context| context.constant(&[0.0], &[]))
            .is_err()
    );
    assert!(
        work.gradient(|p, _| Ok(p.affine(f64::INFINITY, 0.0)?.sum_all()?))
            .is_err()
    );
    assert!(
        work.gradient(|p, _| {
            Var::from_tensor(p)?.set(&p.affine(1.0, 1.0)?)?;
            Ok(p.sum_all()?)
        })
        .is_err()
    );
    assert!(
        work.optimize(|p, context| {
            if context.step == 1 {
                return Err(Error::Invalid("fixture failure"));
            }
            Ok(p.sum_all()?)
        })
        .is_err()
    );
    let mut huge = metadata.clone();
    huge.learning_rate = 17.0;
    assert!(
        ApproximateRegion::open(&weights, huge)
            .unwrap()
            .optimize(|p, _| Ok(p.sum_all()?))
            .is_err()
    );
    assert_eq!(bits(&weights), before);
    let mut too_small = metadata.clone();
    too_small.limits.region_cells = 2;
    assert!(ApproximateRegion::open(&weights, too_small).is_err());
    let mut too_small = metadata.clone();
    too_small.limits.graph_nodes = 1;
    assert!(
        ApproximateRegion::open(&weights, too_small)
            .unwrap()
            .gradient(|p, _| Ok(p.sum_all()?))
            .is_err()
    );
    let mut invalid = metadata.clone();
    invalid.region.slot = Some(11);
    assert!(ApproximateRegion::open(&weights, invalid).is_err());
    let mut invalid = metadata.clone();
    invalid.region.axes[0] = Span { lo: 10, hi: 11 };
    assert!(ApproximateRegion::open(&weights, invalid).is_err());
    let mut invalid = metadata.clone();
    invalid.region.axes[1].hi = 17;
    assert!(ApproximateRegion::open(&weights, invalid).is_err());
    let mut invalid = metadata;
    invalid.region.axes[1].hi = invalid.region.axes[1].lo;
    assert!(ApproximateRegion::open(&weights, invalid).is_err());

    let candidate = work.optimize(|p, _| Ok(p.sum_all()?)).unwrap();
    weights.allocate_slot(Block::Main(1), 50).unwrap();
    let resized = bits(&weights);
    assert!(candidate.apply_to_scratch(&mut weights).is_err());
    assert_eq!(bits(&weights), resized);
}

#[test]
fn rank_three_partial_region_uses_last_axis_fastest() {
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let name = "layers.0.self_attn.q_conv1d.weight";
    for (i, value) in weights.tensor_mut(name).unwrap().iter_mut().enumerate() {
        *value = i as f32 / 64.0;
    }
    let before = weights.tensor(name).unwrap().to_vec();
    let metadata = settings(region(&weights, name, None, &[(3, 5), (0, 1), (1, 3)]));
    let work = ApproximateRegion::open(&weights, metadata).unwrap();
    assert_eq!(work.shape(), [2, 1, 2]);
    assert_eq!(
        work.original(),
        [before[13], before[14], before[17], before[18]]
    );
    let candidate = work
        .optimize(|parameter, _| Ok(parameter.sum_all()?))
        .unwrap();
    candidate.apply_to_scratch(&mut weights).unwrap();
    for (i, (&old, &new)) in before.iter().zip(weights.tensor(name).unwrap()).enumerate() {
        if let Some(local) = [13, 14, 17, 18].iter().position(|&j| j == i) {
            assert_eq!(new.to_bits(), candidate.values()[local].to_bits());
        } else {
            assert_eq!(old.to_bits(), new.to_bits());
        }
    }
}

#[test]
fn final_cpu_rounding_is_nearest_even_and_nonfinite_gradient_fails() {
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let norm = weights.tensor_mut("norm.weight").unwrap();
    norm[1] = 1.0;
    norm[2] = f32::from_bits(1.0f32.to_bits() + 1);
    let mut metadata = settings(region(&weights, "norm.weight", None, &[(1, 3)]));
    metadata.steps = 1;
    // Half a binary32 ULP at 1. Both additions are exact in binary64, and
    // their binary32 midpoints must round to the two even significands.
    metadata.learning_rate = 1.0 / 16_777_216.0;
    let work = ApproximateRegion::open(&weights, metadata.clone()).unwrap();
    let candidate = work.optimize(|p, _| Ok(p.sum_all()?.neg()?)).unwrap();
    assert_eq!(candidate.values()[0].to_bits(), 1.0f32.to_bits());
    assert_eq!(candidate.values()[1].to_bits(), 1.0f32.to_bits() + 2);
    let mut invalid = metadata.clone();
    invalid.steps = 0;
    assert!(ApproximateRegion::open(&weights, invalid).is_err());
    let mut invalid = metadata.clone();
    invalid.learning_rate = f64::NAN;
    assert!(invalid.encode_settings().is_err());
    let mut invalid = metadata;
    invalid.limits.graph_elements = 2;
    assert!(
        ApproximateRegion::open(&weights, invalid)
            .unwrap()
            .gradient(|p, _| Ok(p.sum_all()?))
            .is_err()
    );

    let zero = settings(region(&weights, "norm.weight", None, &[(4, 5)]));
    let work = ApproximateRegion::open(&weights, zero).unwrap();
    assert!(matches!(
        work.gradient(|p, _| Ok(p.sqrt()?.sum_all()?)),
        Err(Error::NonFinite("gradient"))
    ));
    assert!(
        work.gradient(|p, context| {
            let invalid = context.constant(&[f32::NAN], &[1])?;
            Ok(p.add(&invalid)?.sum_all()?)
        })
        .is_err()
    );
}

#[test]
fn format_two_pinned_region_and_grow_footprint_replay() {
    use nacre_edit::{EditPayload, Kind, Limits as EditLimits, Op, Origin, Recipe, TrialContext};
    use nacre_model::{GrowthAxis, Profile};
    use nacre_store::{Point, Release, Store, zero_hash};
    use nacre_work::replay_edit_footprint;
    let path = std::env::temp_dir().join(format!("nacre-work-growth-{}", std::process::id()));
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    let store = Store::open(&path).unwrap();
    let scratch = Scratch(path);
    let initial = Manifest::genesis(Profile::Nacre).unwrap();
    let coordinates = [[255, 255], [255, 256], [256, 255], [256, 256]];
    let values = [0x8000_0000u32, 1, 0x807f_ffff, 0x3f80_0000];
    let geometry = initial.tensor("embed_tokens.weight").unwrap().geometry();
    let mut fields = std::collections::BTreeMap::new();
    for (coord, word) in coordinates.iter().zip(values) {
        let (j, offset) = geometry
            .locate(geometry.logical_index(coord).unwrap())
            .unwrap();
        let data = fields
            .entry(j)
            .or_insert_with(|| vec![0; nacre_store::CHUNK_BYTES]);
        data[4 * offset..4 * offset + 4].copy_from_slice(&word.to_le_bytes());
    }
    let parent = Manifest::build(initial.config().clone(), |spec, geometry, j| {
        if spec.name == "embed_tokens.weight"
            && let Some(data) = fields.get(&j)
        {
            store.put_field(data)
        } else {
            zero_hash(geometry.chunk_elements(j)?)
        }
    })
    .unwrap();
    let anchor = Release::new(
        3,
        0,
        [0x42; 32],
        Point {
            height: 7,
            model: parent.model_hash(),
        },
    )
    .unwrap();
    store.publish(&anchor, &parent, |_| Ok(())).unwrap();
    let pin = store.pin(&anchor, |_| Ok(())).unwrap();
    let src = Region {
        tensor_id: 0,
        slot: None,
        axes: vec![Span { lo: 255, hi: 257 }, Span { lo: 255, hi: 257 }],
    };
    let metadata = settings(src.clone());
    let saved = metadata.encode_settings().unwrap();
    let loaded = ReplayMetadata::decode_settings(&saved).unwrap();
    let approximate = ApproximateRegion::open_pinned(&pin, loaded).unwrap();
    assert_eq!(approximate.shape(), &[2, 2]);
    assert_eq!(
        approximate
            .original()
            .iter()
            .map(|f| f.to_bits())
            .collect::<Vec<_>>(),
        values
    );

    let dst = Region {
        axes: vec![Span { lo: 255, hi: 257 }, Span { lo: 511, hi: 513 }],
        ..src.clone()
    };
    assert!(dst.resolve(&parent).is_err());
    let payload = EditPayload {
        rebase: false,
        kind: Kind::Add,
        operations: vec![
            Op::Grow {
                axis: GrowthAxis::Residual,
                layer: None,
                to: 768,
            },
            Op::Copy { src, dst },
        ],
        recipe: Recipe {
            method: "fixture".into(),
            probes: Vec::new(),
            data: Vec::new(),
            optimizer: "none".into(),
            settings: Vec::new(),
            seed: [0; 32],
            contributor: Origin::Script {
                builder_id: "fixture".into(),
            },
        },
    };
    let limits = EditLimits::production();
    let context = TrialContext {
        anchor,
        rules: [0x43; 32],
        start: 8,
        trial: 0,
        first_inclusion: 15,
        last_inclusion: 25,
    };
    let bytes = payload.encode(&limits).unwrap();
    let checked = replay_edit_footprint(&pin, context, &bytes, 4, &limits).unwrap();
    assert_eq!(checked.structural_cells(), 79_298_816);
    assert_eq!(checked.destination_cells(), 4);
    assert_eq!(checked.charge().positions().unwrap(), 1218);
    assert!(
        checked
            .accesses()
            .iter()
            .all(|access| access.binding.shape == [154880, 768])
    );
    assert!(replay_edit_footprint(&pin, context, &bytes, 2, &limits).is_err());
    assert_eq!(
        Store::open(&scratch.0).unwrap().current().unwrap(),
        Some(anchor)
    );
}
