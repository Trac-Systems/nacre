use std::{fs, time::Instant};

use nacre_edit::{
    AdmissionLocks, Candidate, EditPayload, Kind, LayerRef, Limits, Op, Origin, Prefix, Recipe,
    TrialContext,
};
use nacre_model::{Config, GrowthAxis};
use nacre_scorer::QuantizedWeights;
use nacre_store::{
    Chunk, Error as StoreError, Layout, Manifest, Patch, PinnedVersion, Point, Region, Release,
    ShapeMap, Span, Store, chunk_hash, transition_batch,
};
use serde_json::json;

use crate::{REPLACE_SEED, Random, Result, Shape, hex, measure};

fn recipe() -> Recipe {
    Recipe {
        method: "synthetic-bench".into(),
        probes: vec![],
        data: vec![],
        optimizer: "none".into(),
        settings: vec![],
        seed: [0; 32],
        contributor: Origin::Script {
            builder_id: "nacre-bench".into(),
        },
    }
}

fn extent(shape: &[usize]) -> Result<Vec<Span>> {
    shape
        .iter()
        .map(|&n| {
            Ok(Span {
                lo: 0,
                hi: u32::try_from(n)?,
            })
        })
        .collect()
}

fn replacement(manifest: &Manifest, limit: Limits) -> Result<EditPayload> {
    let count = manifest.stats().parameters;
    if count > limit.values || 4 * count > limit.payload_bytes {
        return Err("dense payload exceeds configured edit resources".into());
    }
    let mut rng = Random::new(REPLACE_SEED);
    let mut operations = Vec::new();
    for (tensor_id, tensor) in manifest.tensors().iter().enumerate() {
        let name = tensor.name();
        let tensor_id = u64::try_from(tensor_id)?;
        let axes = extent(tensor.shape())?;
        if name.ends_with(".mlp.gate.weight") || name.ends_with(".mlp.gate.e_score_correction_bias")
        {
            // A router row is owned by a stable slot. All supplied shapes
            // have contiguous slot IDs starting at zero.
            for row in 0..axes[0].hi {
                let mut axes = axes.clone();
                axes[0] = Span {
                    lo: row,
                    hi: row + 1,
                };
                operations.push(replace(
                    Region {
                        tensor_id,
                        slot: Some(row),
                        axes,
                    },
                    &mut rng,
                )?);
            }
        } else {
            let slot = name
                .split_once(".mlp.experts.")
                .map(|(_, tail)| tail.split('.').next().expect("expert ID").parse())
                .transpose()?;
            operations.push(replace(
                Region {
                    tensor_id,
                    slot,
                    axes,
                },
                &mut rng,
            )?);
        }
    }
    Ok(EditPayload {
        rebase: false,
        kind: Kind::Replace,
        operations,
        recipe: recipe(),
    })
}

fn replace(dst: Region, rng: &mut Random) -> Result<Op> {
    let count = usize::try_from(dst.cells()?)?;
    let mut values = Vec::new();
    values.try_reserve_exact(count)?;
    values.extend((0..count).map(|_| rng.weight_bits()));
    Ok(Op::Replace { dst, values })
}

fn growth(config: &Config, shape: Shape) -> Result<EditPayload> {
    let old_h = u32::try_from(config.h)?;
    let (mut operations, name, axes) = if shape == Shape::Tiny {
        let d = u32::try_from(config.d)?;
        let f = u32::try_from(config.f)?;
        (
            vec![
                Op::Widen {
                    layer: LayerRef::Main(0),
                    new_intermediate: d + 16,
                },
                Op::Widen {
                    layer: LayerRef::Mtp,
                    new_intermediate: f + 16,
                },
            ],
            "layers.0.mlp.gate_proj.weight",
            vec![Span { lo: d, hi: d + 1 }, Span { lo: 0, hi: 1 }],
        )
    } else {
        (
            vec![
                Op::Grow {
                    axis: GrowthAxis::Residual,
                    layer: None,
                    to: old_h + 256,
                },
                Op::Grow {
                    axis: GrowthAxis::BlockWidth,
                    layer: Some(LayerRef::Main(0)),
                    to: old_h + 256,
                },
            ],
            "embed_tokens.weight",
            vec![
                Span { lo: 0, hi: 1 },
                Span {
                    lo: old_h,
                    hi: old_h + 1,
                },
            ],
        )
    };
    let changes = operations
        .iter()
        .filter_map(Op::change)
        .map(nacre_edit::Change::store_change)
        .collect::<nacre_edit::Result<Vec<_>>>()?;
    let layout = ShapeMap::new(transition_batch(config, &changes)?)?;
    let tensor_id = layout
        .geometries()
        .position(|(key, _)| key == name)
        .ok_or("missing growth destination")? as u64;
    let dst = Region {
        tensor_id,
        slot: None,
        axes,
    };
    operations.push(replace(dst, &mut Random::new(REPLACE_SEED))?);
    Ok(EditPayload {
        rebase: false,
        kind: Kind::Add,
        operations,
        recipe: recipe(),
    })
}

fn release(height: u64, manifest: &Manifest, tag: u8) -> nacre_store::Result<Release> {
    Release::new(
        4,
        0,
        [tag; 32],
        Point {
            height,
            model: manifest.model_hash(),
        },
    )
}

fn checked_pair(
    a: &Release,
    b: &Release,
    expected_a: Release,
    expected_b: Release,
) -> nacre_store::Result<()> {
    if (*a, *b) != (expected_a, expected_b) {
        return Err(StoreError::Invalid("unexpected synthetic endpoints"));
    }
    Ok(())
}

pub fn run(
    store: &Store,
    manifest: &Manifest,
    shape: Shape,
    packed: &QuantizedWeights,
    fresh: bool,
) -> Result<()> {
    let anchor = release(0, manifest, 1)?;
    if store.current()?.is_some_and(|current| current != anchor) {
        return Err(
            "replay store has a different current release; use a dedicated benchmark store".into(),
        );
    }
    let (_, _) = measure("replay_parent_publish", || {
        store.publish(&anchor, manifest, |release| {
            checked_pair(release, release, anchor, anchor)
        })?;
        Ok(((), json!({"model": hex(&anchor.point.model)})))
    })?;
    let (pin, _) = measure("replay_manifest_and_fields_check", || {
        let pin = store.pin(&anchor, |release| {
            checked_pair(release, release, anchor, anchor)
        })?;
        Ok((
            pin,
            json!({"model": hex(&anchor.point.model), "fields": manifest.fields().len(),
            "weights_bytes": manifest.stats().parameters * 4}),
        ))
    })?;
    let mut limits = Limits::production();
    if shape == Shape::TenB {
        limits = limits.scale_resources(5);
        limits.score_budget = 23_040_000_000_000_000;
    }
    let (payload, _) = measure("dense_replace_input", || {
        let payload = replacement(manifest, limits)?;
        Ok((
            payload,
            json!({"destination_cells": manifest.stats().parameters}),
        ))
    })?;
    candidate_run(
        &pin,
        payload,
        limits,
        "dense_replace",
        2,
        fresh.then_some(packed),
        fresh,
    )?;
    if fresh {
        verify_restored(&pin, packed, "dense_replace")?;
    }
    let payload = growth(manifest.config(), shape)?;
    candidate_run(
        &pin,
        payload,
        limits,
        "batch_growth",
        3,
        Some(packed),
        fresh,
    )?;
    if fresh {
        verify_restored(&pin, packed, "batch_growth")?;
    }
    Ok(())
}

fn candidate_run(
    pin: &PinnedVersion,
    payload: EditPayload,
    limits: Limits,
    case: &str,
    tag: u8,
    packed: Option<&QuantizedWeights>,
    fresh: bool,
) -> Result<()> {
    let anchor = *pin.release();
    let context = TrialContext {
        anchor,
        rules: [42; 32],
        start: 1,
        trial: 0,
        first_inclusion: 8,
        last_inclusion: 18,
    };
    let prefix = Prefix::new(pin, context, 8, limits, pin.manifest().stats().parameters)?;
    let (admitted, _) = measure("replay_declaration_check", || {
        let declaration = payload.declaration(anchor.point.height, &limits)?;
        let checked = declaration.check_under_selector(pin, context, 4, &limits)?;
        let destinations = checked.destination_cells();
        let positions = checked.charge().positions()?;
        let admitted = AdmissionLocks::new(context, limits)?
            .admit(checked)?
            .ok_or("synthetic declaration was not admitted")?;
        Ok((
            admitted,
            json!({"case": case, "destination_cells": destinations, "charged_positions": positions}),
        ))
    })?;
    let (candidate, _) = measure("replay_apply", || {
        let candidate = prefix.apply(&admitted, &payload)?;
        let result = json!({"case": case, "model": hex(&candidate.manifest().model_hash()),
            "parameters": candidate.manifest().stats().parameters, "payload_bytes": candidate.usage().bytes,
            "operations": payload.operations.len()});
        Ok((candidate, result))
    })?;
    drop(payload);
    verify_changed_chunks(case, &candidate)?;
    let child = release(8, candidate.manifest(), tag)?;
    let patch = Patch::build(anchor, child, pin.manifest(), candidate.manifest().clone())?;
    let verified = patch.verify(pin.manifest(), |a, b| checked_pair(a, b, anchor, child))?;
    let reverse = Patch::build(child, anchor, candidate.manifest(), pin.manifest().clone())?;
    let reverse = reverse.verify(candidate.manifest(), |a, b| {
        checked_pair(a, b, child, anchor)
    })?;
    let install = measure("replay_install", || {
        let started = Instant::now();
        let sync = pin.store().install_measured(&verified, |digest, _| {
            Chunk::new(
                candidate
                    .fields()
                    .get(&digest)
                    .ok_or(StoreError::Unavailable(digest))?
                    .to_vec(),
            )
        })?;
        let elapsed = started.elapsed();
        if pin.store().current()? != Some(child) {
            return Err("child release was not published".into());
        }
        Ok((
            (),
            json!({"case": case, "model": hex(&child.point.model), "missing_fields": patch.missing().len(), "new_field_bytes": patch.raw_bytes(),
                "durable_sync_calls": sync.calls, "durable_sync_seconds": sync.elapsed.as_secs_f64(),
                "install_without_sync_seconds": (elapsed - sync.elapsed).as_secs_f64()}),
        ))
    });
    if pin.store().current()? == Some(child) {
        measure("replay_rollback", || {
            let started = Instant::now();
            let sync = pin
                .store()
                .install_measured(&reverse, |digest, _| Err(StoreError::Unavailable(digest)))?;
            let elapsed = started.elapsed();
            if pin.store().current()? != Some(anchor) {
                return Err("rollback did not restore parent release".into());
            }
            Ok((
                (),
                json!({"case": case, "restored_model": hex(&anchor.point.model),
                    "durable_sync_calls": sync.calls, "durable_sync_seconds": sync.elapsed.as_secs_f64(),
                    "rollback_without_sync_seconds": (elapsed - sync.elapsed).as_secs_f64()}),
            ))
        })?;
    }
    install?;
    if let Some(packed) = packed {
        let (updated, _) = measure("changed_group_requantization", || {
            let updated = packed.requantize(pin.store(), &verified)?;
            let mut reused = 0;
            let mut rebuilt = 0;
            for tensor in candidate.manifest().tensors() {
                let previous = packed.blocks(tensor.name()).unwrap_or_default();
                for (idx, block) in updated.blocks(tensor.name())?.iter().enumerate() {
                    if previous
                        .get(idx)
                        .is_some_and(|old| std::ptr::eq(old.codes(), block.codes()))
                    {
                        reused += 1;
                    } else {
                        rebuilt += 1;
                    }
                }
            }
            Ok((
                updated,
                json!({"case": case, "model": hex(&child.point.model), "reused_blocks": reused, "rebuilt_blocks": rebuilt}),
            ))
        })?;
        let clean = fresh
            .then(|| read_and_pack(pin.store(), candidate.manifest(), case, "child"))
            .transpose()?;
        measure("clean_requantization_check", || {
            let clean = match clean {
                Some(clean) => clean,
                None => QuantizedWeights::from_store(pin.store(), candidate.manifest())?,
            };
            check_packed(candidate.manifest(), &updated, &clean)?;
            Ok(((), json!({"case": case, "equal": true})))
        })?;
    }
    Ok(())
}

fn read_and_pack(
    store: &Store,
    manifest: &Manifest,
    case: &str,
    version: &str,
) -> Result<QuantizedWeights> {
    let id = manifest.model_hash();
    let expected_manifest = manifest.encode()?;
    let (weights, _) = measure("storage_read", || {
        let bytes = fs::read(store.manifest_path(id))?;
        if bytes != expected_manifest {
            return Err("stored manifest differs from clean canonical bytes".into());
        }
        let decoded = Manifest::decode(&bytes)?;
        Ok((
            store.materialize(&decoded)?,
            json!({
                "case": case, "version": version, "model": hex(&id), "logical_weight_bytes": manifest.stats().parameters * 4,
            }),
        ))
    })?;
    let (packed, _) = measure("storage_pack", || {
        let packed = QuantizedWeights::new(&weights)?;
        Ok((
            packed,
            json!({"case": case, "version": version, "model": hex(&id)}),
        ))
    })?;
    Ok(packed)
}

fn verify_restored(pin: &PinnedVersion, packed: &QuantizedWeights, case: &str) -> Result<()> {
    if pin.store().current()?.as_ref() != Some(pin.release()) {
        return Err("restore check found the wrong current release".into());
    }
    let restored = read_and_pack(pin.store(), pin.manifest(), case, "restored")?;
    measure("storage_restored_check", || {
        check_packed(pin.manifest(), &restored, packed)?;
        Ok((
            (),
            json!({"case": case, "manifest_bytes_equal": true, "packed_bytes_equal": true}),
        ))
    })?;
    Ok(())
}

fn check_packed(
    manifest: &Manifest,
    actual: &QuantizedWeights,
    clean: &QuantizedWeights,
) -> Result<()> {
    if actual.model_hash() != manifest.model_hash() || actual.model_hash() != clean.model_hash() {
        return Err("quantization identity differs".into());
    }
    for tensor in manifest.tensors() {
        let a = actual.blocks(tensor.name())?;
        let b = clean.blocks(tensor.name())?;
        if a.len() != b.len()
            || a.iter().zip(b).any(|(a, b)| {
                a.key() != b.key() || a.codes() != b.codes() || a.scales() != b.scales()
            })
        {
            return Err(format!("clean quantization differs for {}", tensor.name()).into());
        }
    }
    Ok(())
}

fn verify_changed_chunks(case: &str, candidate: &Candidate) -> Result<()> {
    measure("changed_chunk_rehash", || {
        let mut bytes = 0usize;
        for (digest, field) in candidate.fields() {
            if &chunk_hash(field)? != digest {
                return Err("changed chunk digest differs".into());
            }
            bytes += field.len();
        }
        Ok((
            (),
            json!({"case": case, "fields": candidate.fields().len(), "bytes": bytes}),
        ))
    })?;
    Ok(())
}
