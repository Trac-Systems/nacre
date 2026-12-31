use crate::local::Verification as Verify;
use std::collections::{BTreeMap, HashSet};

use nacre_codec::{Decode, Encode, Hash, Reader, VarU64};
use nacre_edit::{
    Change, CheckedDeclaration, EditPayload, Kind, LayerRef, Op, Origin, Region, Span,
};
use nacre_store::Manifest;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::super::{Method, Review, Source, hex};
use super::Code;
use super::planning::{Plan, Planning, defaults, same_value};

pub(super) fn verify<'a>(
    review: &Review,
    edit: &'a EditPayload,
    manifest: &Manifest,
    checked: &CheckedDeclaration,
    live_rank: u128,
) -> Result<(&'a str, &'a [String]), Code> {
    let recipe = &edit.recipe;
    let Origin::Model { model_id, requests } = &recipe.contributor else {
        return Err(Code::PermissionDenied);
    };
    let mut seed = blake3::Hasher::new();
    seed.update(b"nacre-contributor-trainer-seed");
    seed.update(&u64::from(review.seed).to_le_bytes());
    if edit.rebase || !matches!(edit.kind, Kind::Add | Kind::Refine) {
        return Err(Verify::RecipeInputs.refuse());
    }
    if recipe.seed != *seed.finalize().as_bytes() {
        return Err(Verify::RecipeSeed.refuse());
    }
    if !(1..=256).contains(&requests.len()) || !recipe.probes.is_empty() {
        return Err(Verify::RecipeRequests.refuse());
    }
    if recipe.data.len() != review.sources.len()
        || recipe
            .data
            .iter()
            .zip(&review.sources)
            .any(|(data, source)| {
                data.content_hash != source.content
                    || data.license != source.license
                    || data.locator.is_some()
            })
    {
        return Err(Verify::RecipeData.refuse());
    }
    if let Some(planning) = &review.planning {
        check_regions(checked, planning)?;
    }

    match (
        review.method,
        recipe.method.as_str(),
        recipe.optimizer.as_str(),
    ) {
        (Method::WeightSpace, "trainer/weight-space/v1", "none") => {
            if review.fit.is_some() || review.requested_plan.is_some() {
                return Err(Verify::WeightFit.refuse());
            }
            weight_space(
                &review.sources,
                &recipe.settings,
                &edit.operations,
                manifest,
                review.planning.as_ref().map(|plan| &plan.effective),
            )?;
        }
        (Method::Gradient, "trainer/gradient", "adamw")
        | (Method::Grow, "trainer/grow", "adamw") => {
            gradient(review, edit, manifest, checked, live_rank)?;
        }
        _ => return Err(Code::PermissionDenied),
    }
    Ok((model_id, requests))
}

fn field<T: Decode>(reader: &mut Reader<'_>) -> Result<T, Code> {
    T::decode(reader).map_err(|_| Verify::SettingsField.refuse())
}

fn count(reader: &mut Reader<'_>, max: usize) -> Result<usize, Code> {
    let VarU64(len) = field(reader)?;
    let len = usize::try_from(len).map_err(|_| Verify::SettingsCountWidth.refuse())?;
    if !(1..=max).contains(&len) {
        return Err(Verify::SettingsCount.refuse());
    }
    Ok(len)
}

fn weight_space(
    sources: &[Source],
    settings: &[u8],
    operations: &[Op],
    manifest: &Manifest,
    effective: Option<&Plan>,
) -> Result<(), Code> {
    let mut reader = Reader::new(settings);
    let version = field::<u16>(&mut reader)?;
    let branch = field::<u8>(&mut reader)?;
    let parent = field::<Hash>(&mut reader)?;
    let length = field::<u32>(&mut reader)?;
    let windows = field::<u32>(&mut reader)?;
    let validation_windows = field::<u32>(&mut reader)?;
    let rank = field::<u32>(&mut reader)?;
    let ridge = f64::from_bits(field(&mut reader)?);
    if version != 1
        || branch > 1
        || parent != manifest.model_hash()
        || !(2..=2048).contains(&length)
        || !(1..=128).contains(&windows)
        || !(1..=128).contains(&validation_windows)
        || !(1..=8).contains(&rank)
        || !(0.0..=1000.0).contains(&ridge)
    {
        return Err(Verify::WeightHeader.refuse());
    }
    let scales = count(&mut reader, 32)?;
    let mut distinct = std::collections::BTreeSet::new();
    let mut values = Vec::with_capacity(scales);
    for _ in 0..scales {
        let bits = field(&mut reader)?;
        if !(0.000001..=100.0).contains(&f64::from_bits(bits)) || !distinct.insert(bits) {
            return Err(Verify::Scale.refuse());
        }
        values.push(f64::from_bits(bits));
    }
    if let Some(plan) = effective {
        let defaults = defaults(Method::WeightSpace);
        let setting = |name| plan.hyper.get(name).unwrap_or(&defaults[name]);
        let configured = setting("scales")
            .as_array()
            .ok_or_else(|| Verify::PlanScales.refuse())?;
        if setting("seq_len").as_u64() != Some(u64::from(length))
            || setting("windows").as_u64() != Some(u64::from(windows))
            || setting("validation_windows").as_u64() != Some(u64::from(validation_windows))
            || setting("rank").as_u64() != Some(u64::from(rank))
            || setting("ridge").as_f64().map(f64::to_bits) != Some(ridge.to_bits())
            || setting("quant") != true
            || !matches!(setting("device").as_str(), Some("cpu" | "cuda" | "mps"))
            || configured.len() != scales
            || !configured
                .iter()
                .zip(values)
                .all(|(expected, actual)| expected.as_f64() == Some(actual))
            || (scales as u64) > plan.budget.steps
        {
            return Err(Verify::WeightPlan.refuse());
        }
    }
    if field::<u32>(&mut reader)? as usize >= scales {
        return Err(Verify::ChosenScale.refuse());
    }
    let length = count(&mut reader, rank as usize)?;
    let columns = (0..length)
        .map(|_| field::<u32>(&mut reader))
        .collect::<Result<Vec<_>, _>>()?;
    if !columns.windows(2).all(|pair| pair[0] < pair[1])
        || columns[length - 1] as usize >= manifest.config().h
        || count(&mut reader, 16)? != sources.len()
    {
        return Err(Verify::Columns.refuse());
    }
    for source in sources {
        if field::<u64>(&mut reader)? != source.weight.to_bits()
            || field::<Hash>(&mut reader)? != source.index_sha256
        {
            return Err(Verify::SourceIndex.refuse());
        }
    }
    if reader.remaining() != 0 {
        return Err(Verify::SettingsEnd.refuse());
    }

    let vocabulary = Span {
        lo: 0,
        hi: manifest.config().v as u32,
    };
    if branch == 0 {
        let span = Span {
            lo: columns[0],
            hi: columns[length - 1] + 1,
        };
        if span.hi - span.lo != length as u32 || span.lo / 64 != (span.hi - 1) / 64 {
            return Err(Verify::ColumnSpan.refuse());
        }
        let [embedding, gain, head] = operations else {
            return Err(Verify::BootstrapWrites.refuse());
        };
        replace(
            manifest,
            embedding,
            "embed_tokens.weight",
            &[vocabulary, span],
        )?;
        replace(manifest, gain, "norm.weight", &[span])?;
        replace(manifest, head, "lm_head.weight", &[vocabulary, span])?;
    } else {
        if operations.len() != length {
            return Err(Verify::HeadWrites.refuse());
        }
        for (&column, op) in columns.iter().zip(operations) {
            let span = Span {
                lo: column,
                hi: column + 1,
            };
            replace(manifest, op, "lm_head.weight", &[vocabulary, span])?;
        }
    }
    Ok(())
}

fn replace(manifest: &Manifest, op: &Op, name: &str, axes: &[Span]) -> Result<(), Code> {
    let Op::Replace { dst, .. } = op else {
        return Err(Verify::Replacement.refuse());
    };
    let binding = dst
        .resolve(manifest)
        .map_err(|_| Verify::ReplacementBinding.refuse())?;
    if binding.slot.is_some() || binding.name != name || binding.axes != axes {
        return Err(Verify::ReplacementAxes.refuse());
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    hyper: BTreeMap<String, Value>,
    regions: Vec<Value>,
    data: Vec<(String, String, f64)>,
    budget: Budget,
    fit: Option<Selection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Budget {
    seconds: f64,
    steps: u64,
    memory_gb: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    version: u8,
    selection: String,
    retained: Option<u64>,
}

fn gradient(
    review: &Review,
    edit: &EditPayload,
    manifest: &Manifest,
    checked: &CheckedDeclaration,
    live_rank: u128,
) -> Result<(), Code> {
    let plan: Settings = serde_json::from_slice(&edit.recipe.settings)
        .map_err(|_| Verify::GradientSchema.refuse())?;
    if plan.data.len() != review.sources.len()
        || plan
            .data
            .iter()
            .zip(&review.sources)
            .any(|((id, hash, weight), source)| {
                *id != source.id || *hash != hex(source.content) || *weight != source.weight
            })
        || plan.budget.steps == 0
        || !(plan.budget.seconds > 0.0 && plan.budget.memory_gb > 0.0)
    {
        return Err(Verify::GradientInputs.refuse());
    }
    let grow = review.method == Method::Grow;
    let mut rank = 8;
    for (name, value) in &plan.hyper {
        let integer = |min, max| value.as_u64().is_some_and(|v| (min..=max).contains(&v));
        let real = |min, max| value.as_f64().is_some_and(|v| (min..=max).contains(&v));
        let allowed = match name.as_str() {
            "seq_len" => integer(2, 2048),
            "validation_windows" => integer(1, 128),
            "batch" => integer(1, 128),
            "rank" => {
                rank = value.as_u64().unwrap_or(0);
                integer(1, 64)
            }
            "warmup" => integer(0, 100000),
            "lr" => real(1e-7, 0.01),
            "clip" => real(0.01, 100.0),
            "weight_decay" => real(0.0, 0.1),
            "init_std" => value.as_f64().is_some_and(|v| 0.0 < v && v <= 1.0),
            "quant" => value.is_boolean(),
            "device" => matches!(value.as_str(), Some("cpu" | "cuda" | "mps")),
            "export" => matches!(value.as_str(), Some("replace" | "low_rank")),
            "vocab_rows" => matches!(value.as_str(), Some("seen" | "all")),
            "structure" => {
                grow && value
                    .as_array()
                    .is_some_and(|items| (1..=32).contains(&items.len()))
            }
            _ => false,
        };
        if !allowed {
            return Err(Verify::GradientHyper.refuse());
        }
    }
    let low_rank = plan.hyper.get("export").and_then(serde_json::Value::as_str) == Some("low_rank");
    let mut changes = Vec::new();
    let mut writes = 0;
    let mut factors = HashSet::new();
    for op in &edit.operations {
        if let Some(change) = op.change() {
            if !grow || writes != 0 {
                return Err(Code::PermissionDenied);
            }
            changes.push(structure(change)?);
            continue;
        }
        match op {
            Op::Replace { .. } => {}
            Op::LowRankAdd {
                dst, rank: actual, ..
            } if low_rank
                && u64::from(*actual) <= rank
                && dst.axes.iter().all(|span| *actual <= span.hi - span.lo) =>
            {
                factors.insert(dst);
            }
            _ => return Err(Verify::GradientWrite.refuse()),
        }
        writes += 1;
    }
    if writes == 0
        || (grow
            && !plan
                .hyper
                .get("structure")
                .is_some_and(|declared| matches_plan_structure(declared, &changes)))
    {
        return Err(Verify::GrowthPlan.refuse());
    }

    // The declaration resolves the destinations against the post-structure
    // layout. It uses the same canonical Use order as the resolved accesses.
    for (usage, access) in checked.declaration().uses.iter().zip(checked.accesses()) {
        let binding = &access.binding;
        if !permits(&plan.regions, binding)
            || factors.contains(&usage.region) && is_router(&binding.name)
        {
            return Err(Code::PermissionDenied);
        }
    }
    check_fit(
        review,
        &plan,
        manifest,
        checked,
        &edit.operations,
        live_rank,
        !factors.is_empty(),
    )?;
    Ok(())
}

fn is_router(name: &str) -> bool {
    name.ends_with(".mlp.gate.weight") || name.ends_with(".mlp.gate.e_score_correction_bias")
}

fn check_fit(
    review: &Review,
    settings: &Settings,
    manifest: &Manifest,
    checked: &CheckedDeclaration,
    operations: &[Op],
    live_rank: u128,
    factors: bool,
) -> Result<(), Code> {
    let requested = review.planning.as_ref().map(|plan| &plan.effective);
    let (reviewed, selected) = review
        .fit
        .as_ref()
        .zip(settings.fit.as_ref())
        .ok_or_else(|| Verify::FitData.refuse())?;
    let requested = match (requested, &review.requested_plan) {
        (Some(requested), None) | (None, Some(requested)) => requested,
        _ => return Err(Verify::FitPlan.refuse()),
    };
    requested.check_review(review)?;
    if reviewed.version != 1
        || selected.version != reviewed.version
        || selected
            .retained
            .is_some_and(|count| count != reviewed.retained)
        || selected.selection != reviewed.selection
        || settings.regions != requested.regions
        || settings.budget.steps != requested.budget.steps
        || settings.budget.seconds != requested.budget.seconds as f64
        || settings.budget.memory_gb != requested.budget.memory_gb
        || !same_training_hyper(&settings.hyper, &requested.hyper)
    {
        return Err(Verify::FitSettings.refuse());
    }
    let export = if factors { "low_rank" } else { "replace" };
    let requested_rank = requested
        .hyper
        .get("rank")
        .map_or(Some(8), Value::as_u64)
        .filter(|rank| (1..=64).contains(rank))
        .ok_or_else(|| Verify::FitRank.refuse())?;
    let rank = settings.hyper.get("rank").and_then(Value::as_u64);
    if settings.hyper.get("export").and_then(Value::as_str) != Some(export)
        || factors
            && rank
                .is_none_or(|rank| !rank_ceiling(u128::from(requested_rank).min(live_rank), rank))
        || !factors && rank.is_some_and(|rank| rank != requested_rank)
    {
        return Err(Verify::FitExport.refuse());
    }
    if selected.selection != selection_digest(operations)?
        || reviewed.retained != retained_rows(manifest, checked)?
    {
        return Err(Verify::FitSelection.refuse());
    }
    Ok(())
}

fn same_training_hyper(
    actual: &BTreeMap<String, Value>,
    requested: &BTreeMap<String, Value>,
) -> bool {
    let training = |name: &str| !matches!(name, "export" | "rank" | "device");
    actual.iter().filter(|(name, _)| training(name)).count()
        == requested.iter().filter(|(name, _)| training(name)).count()
        && requested
            .iter()
            .filter(|(name, _)| training(name))
            .all(|(name, value)| {
                actual
                    .get(name)
                    .is_some_and(|chosen| same_value(chosen, value))
            })
        && actual
            .get("device")
            .is_none_or(|device| requested.get("device") == Some(device))
}

fn rank_ceiling(mut initial: u128, selected: u64) -> bool {
    let selected = u128::from(selected);
    while initial > selected && initial > 0 {
        initial /= 2;
    }
    selected != 0 && selected == initial
}

fn selection_digest(operations: &[Op]) -> Result<String, Code> {
    let writes = operations.iter().filter(|op| op.change().is_none()).count();
    let mut digest = Sha256::new();
    digest.update(VarU64(writes as u64).encode_to_vec());
    for op in operations.iter().filter(|op| op.change().is_none()) {
        let (tag, dst, rank) = match op {
            Op::Replace { dst, .. } => (0, dst, 0),
            Op::LowRankAdd {
                dst,
                rank,
                left,
                right,
                scale,
            } if *scale == 1.0_f32.to_bits()
                && shorter_factors(dst, left.len() as u128, right.len() as u128)? =>
            {
                (1, dst, *rank)
            }
            _ => return Err(Verify::FactorSize.refuse()),
        };
        digest.update([tag]);
        digest.update(
            dst.encode()
                .map_err(|_| Verify::DestinationEncoding.refuse())?,
        );
        digest.update(rank.to_le_bytes());
    }
    Ok(hex(digest.finalize().into()))
}

fn shorter_factors(dst: &Region, left: u128, right: u128) -> Result<bool, Code> {
    let cells = dst.cells().map_err(|_| Verify::DestinationCells.refuse())?;
    if left == 0 || right == 0 || cells == 0 {
        return Ok(false);
    }
    let count = |words: u128| u128::from(words.ilog2() / 7 + 1);
    Ok(8 + count(left) + count(right) + 4 * (left + right) < count(cells) + 4 * cells)
}

fn retained_rows(manifest: &Manifest, checked: &CheckedDeclaration) -> Result<u64, Code> {
    let mut rows = 0u64;
    let mut bootstrap = [0u64; 3];
    for access in checked.accesses() {
        let binding = &access.binding;
        let first = binding
            .axes
            .first()
            .ok_or_else(|| Verify::RowAxis.refuse())?;
        let count = u64::from(first.hi - first.lo);
        rows = rows.checked_add(count).ok_or(Code::LimitExceeded)?;
        let index = match binding.name.as_str() {
            "embed_tokens.weight" => 0,
            "norm.weight" => 1,
            "lm_head.weight" => 2,
            _ => continue,
        };
        bootstrap[index] += count;
    }
    for tensor in manifest.tensors() {
        for (index, digest) in tensor.chunks().iter().enumerate() {
            let cells = tensor
                .geometry()
                .chunk_elements(index)
                .map_err(|_| Verify::ChunkSize.refuse())?;
            if *digest != nacre_store::zero_hash(cells).map_err(|_| Verify::ZeroChunk.refuse())? {
                return Ok(rows);
            }
        }
    }
    if bootstrap.contains(&0) {
        return Err(Verify::BootstrapCoverage.refuse());
    }
    // Final gains and one row from each vocabulary path are mandatory.
    rows.checked_sub(bootstrap[1] + 2)
        .ok_or_else(|| Verify::BootstrapCount.refuse())
}

pub(super) fn check_regions(
    declaration: &nacre_edit::CheckedDeclaration,
    planning: &Planning,
) -> Result<(), Code> {
    let plan = &planning.effective;
    let regions = &plan.regions;
    if declaration.accesses().iter().any(|access| {
        !planning.permits_owner(&access.binding.name) || !permits(regions, &access.binding)
    }) {
        return Err(Code::PermissionDenied);
    }
    if plan.method == Method::WeightSpace {
        let complete = regions.len() == 3
            && ["embed_tokens.weight", "norm.weight", "lm_head.weight"]
                .iter()
                .all(|name| regions.iter().any(|region| region == *name));
        if !complete && regions.as_slice() != [serde_json::Value::from("lm_head.weight")] {
            return Err(Code::PermissionDenied);
        }
    }
    Ok(())
}

fn permits(regions: &[serde_json::Value], binding: &nacre_store::Binding) -> bool {
    !binding.name.starts_with("mtp.")
        && regions.iter().any(|region| {
            if let Some(name) = region.as_str() {
                return super::planning::matches_region(name, &binding.name);
            }
            let Some(fields) = region.as_object().filter(|fields| fields.len() == 2) else {
                return false;
            };
            let Some(name) = fields.get("tensor").and_then(serde_json::Value::as_str) else {
                return false;
            };
            let Some([lo, hi]) = fields
                .get("rows")
                .and_then(serde_json::Value::as_array)
                .map(Vec::as_slice)
            else {
                return false;
            };
            super::planning::matches_region(name, &binding.name)
                && binding.axes.first().is_some_and(|span| {
                    lo.as_u64().zip(hi.as_u64()).is_some_and(|(lo, hi)| {
                        lo <= u64::from(span.lo) && u64::from(span.hi) <= hi
                    })
                })
        })
}

fn structure(change: Change) -> Result<serde_json::Value, Code> {
    use serde_json::json;

    let layer = |layer| match layer {
        LayerRef::Main(index) => json!(index),
        LayerRef::Mtp => json!("mtp"),
    };
    Ok(match change {
        Change::Release { .. } => return Err(Code::PermissionDenied),
        Change::Allocate { layer: at, slot } => {
            json!({"op":"allocate","layer":layer(at),"slot":slot})
        }
        Change::Widen {
            layer: at,
            new_intermediate,
        } => {
            json!({"op":"widen","layer":layer(at),"to":new_intermediate})
        }
        Change::AddLayer => json!({"op":"add_layer"}),
        Change::Enable { layer: at, slot } => json!({"op":"enable","layer":layer(at),"slot":slot}),
        Change::ClearBypass { index } => json!({"op":"clear_bypass","index":index}),
        Change::Grow {
            axis,
            layer: at,
            to,
        } => match at {
            Some(at) => json!({"op":"grow","axis":axis as u8,"layer":layer(at),"to":to}),
            None => json!({"op":"grow","axis":axis as u8,"to":to}),
        },
    })
}

fn matches_plan_structure(declared: &serde_json::Value, actual: &[serde_json::Value]) -> bool {
    declared.as_array().is_some_and(|steps| {
        steps.len() == actual.len()
            && steps.iter().zip(actual).all(|(step, actual)| {
                if step["op"] == "grow" && step.get("layer").is_some_and(|layer| layer.is_null()) {
                    let mut step = step.as_object().cloned().unwrap_or_default();
                    step.remove("layer");
                    actual.as_object() == Some(&step)
                } else {
                    step == actual
                }
            })
    })
}

#[cfg(test)]
mod tests {
    use nacre_codec::Encode;
    use nacre_edit::Region;
    use nacre_model::Config;
    use serde_json::json;

    use super::*;

    #[test]
    fn fitted_selection_binds_order_coordinates_and_factor_rank() {
        let dst = Region {
            tensor_id: 7,
            slot: Some(5),
            axes: vec![Span { lo: 0, hi: 64 }; 2],
        };
        let replace = Op::Replace {
            dst: dst.clone(),
            values: vec![0; 4096],
        };
        let factors = |rank| Op::LowRankAdd {
            dst: Region {
                tensor_id: 9,
                ..dst.clone()
            },
            rank,
            left: vec![1.0_f32.to_bits(); 64 * rank as usize],
            right: vec![1.0_f32.to_bits(); 64 * rank as usize],
            scale: 1.0_f32.to_bits(),
        };
        let writes = [replace.clone(), factors(2)];
        let digest = selection_digest(&writes).unwrap();
        // Independently record the NBE count, tags, destinations and ranks.
        let mut wire = vec![2, 0];
        wire.extend(7u64.to_le_bytes());
        wire.push(1);
        wire.extend(5u32.to_le_bytes());
        wire.push(2);
        for bound in [0u32, 64, 0, 64, 0] {
            wire.extend(bound.to_le_bytes());
        }
        let mut second = wire[1..].to_vec();
        second[0] = 1;
        second[1] = 9;
        *second.iter_mut().rev().nth(3).unwrap() = 2;
        wire.extend(second);
        assert_eq!(digest, hex(Sha256::digest(&wire).into()));
        assert_ne!(
            digest,
            selection_digest(&[factors(2), replace.clone()]).unwrap()
        );
        assert_ne!(
            digest,
            selection_digest(&[replace.clone(), factors(1)]).unwrap()
        );
        assert_eq!(
            selection_digest(&[replace, factors(64)]),
            Err(Code::Unverified)
        );
        assert!(rank_ceiling(8, 2));
        assert!(!rank_ceiling(8, 3));
        assert!(!rank_ceiling(8, 0));
    }

    #[test]
    fn teacher_weight_space_settings_bind_the_actual_columns_and_prepared_index() {
        let manifest = Manifest::zero(Config::nacre_tiny()).unwrap();
        let source = Source {
            id: "source".into(),
            revision: String::new(),
            license: String::new(),
            source_bytes: 0,
            content: [0; 32],
            bytes: 0,
            weight: 0.5,
            index: [0; 32],
            index_sha256: [3; 32],
            jsonl: [0; 32],
            provenance: [0; 32],
            fetched: None,
            retained: vec![],
            transform: None,
        };
        let settings = |branch: u8, column: u32| {
            let mut raw = Vec::new();
            1u16.encode(&mut raw);
            branch.encode(&mut raw);
            manifest.model_hash().encode(&mut raw);
            for value in [128u32, 16, 8, 1] {
                value.encode(&mut raw);
            }
            0.01f64.to_bits().encode(&mut raw);
            VarU64(1).encode(&mut raw);
            0.25f64.to_bits().encode(&mut raw);
            0u32.encode(&mut raw);
            VarU64(1).encode(&mut raw);
            column.encode(&mut raw);
            VarU64(1).encode(&mut raw);
            source.weight.to_bits().encode(&mut raw);
            source.index_sha256.encode(&mut raw);
            raw
        };
        let span = Span { lo: 0, hi: 1 };
        let vocabulary = Span {
            lo: 0,
            hi: manifest.config().v as u32,
        };
        let op = |name, axes| Op::Replace {
            dst: Region {
                tensor_id: manifest
                    .tensors()
                    .iter()
                    .position(|tensor| tensor.name() == name)
                    .unwrap() as u64,
                slot: None,
                axes,
            },
            values: vec![],
        };
        let first = [
            op("embed_tokens.weight", vec![vocabulary, span]),
            op("norm.weight", vec![span]),
            op("lm_head.weight", vec![vocabulary, span]),
        ];
        let later = [op("lm_head.weight", vec![vocabulary, span])];
        let sources = std::slice::from_ref(&source);
        assert!(weight_space(sources, &settings(0, 0), &first, &manifest, None).is_ok());
        assert!(weight_space(sources, &settings(1, 0), &later, &manifest, None).is_ok());
        assert!(weight_space(sources, &settings(0, 0), &later, &manifest, None).is_err());
        assert!(weight_space(sources, &settings(1, 1), &later, &manifest, None).is_err());
        let mut wrong_index = settings(1, 0);
        *wrong_index.last_mut().unwrap() ^= 1;
        assert!(weight_space(sources, &wrong_index, &later, &manifest, None).is_err());
    }

    #[test]
    fn teacher_growth_requires_the_ordered_structural_steps() {
        let allocated = structure(Change::Allocate {
            layer: LayerRef::Main(0),
            slot: 2,
        })
        .unwrap();
        let enabled = structure(Change::Enable {
            layer: LayerRef::Main(0),
            slot: 2,
        })
        .unwrap();
        let recorded = [allocated.clone(), enabled.clone()];
        assert!(matches_plan_structure(
            &json!([allocated, enabled]),
            &recorded
        ));
        assert!(!matches_plan_structure(
            &json!([enabled, allocated]),
            &recorded
        ));
        assert!(!matches_plan_structure(&json!([allocated]), &recorded));
        assert!(
            structure(Change::Release {
                layer: LayerRef::Main(0),
                slot: 2
            })
            .is_err()
        );
    }
}
