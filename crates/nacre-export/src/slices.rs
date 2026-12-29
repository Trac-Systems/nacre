//! Deterministic F32 slice layout and exact derivative inventory planning.

use std::{cmp::Reverse, collections::BTreeMap};

use nacre_model::{Config, FeedForward, SELECTED_EXPERTS};
use nacre_store::Manifest;

use crate::{
    Codec, Error, ExportOptions, LayerMap, Result, Slice, folder, json_bytes, projection,
    shard::{Plan, shard_name},
};

/// Measured route counts keyed by (layer number, logical slot ID). MTP is N.
pub type RoutingCounts = BTreeMap<(u32, u32), u64>;

pub struct Preview {
    pub config: Config,
    pub mapping: Vec<LayerMap>,
    /// Sum of indexed file lengths, excluding the ExportIndex itself.
    pub file_bytes: u128,
    /// F32 tensor payload including runtime padding.
    pub weight_bytes: u128,
    pub files: usize,
}

pub(crate) struct Layout {
    pub config: Config,
    pub plan: Plan,
    pub config_bytes: Vec<u8>,
    pub lengths: BTreeMap<String, u64>,
}

impl Layout {
    pub(crate) fn new(
        manifest: &Manifest,
        config: Config,
        options: ExportOptions,
        sliced: bool,
    ) -> Result<Self> {
        let plan = if manifest.config() == &config {
            crate::plan(manifest, options)?
        } else {
            // Derive compact physical names and shapes from the selected slots,
            // then bind each retained tensor to its original logical owner.
            let table = config.tensor_table()?;
            let ordinals: BTreeMap<_, _> = manifest
                .tensors()
                .iter()
                .enumerate()
                .map(|(ordinal, tensor)| (tensor.name(), ordinal))
                .collect();
            let mapping = projection::tensor_mapping(&config, &table)?;
            let mut rows = BTreeMap::new();
            for ((number, old), new) in manifest
                .config()
                .layers
                .iter()
                .chain([&manifest.config().mtp])
                .enumerate()
                .zip(config.layers.iter().chain([&config.mtp]))
            {
                if let (
                    FeedForward::Moe { slots: source, .. },
                    FeedForward::Moe { slots: target, .. },
                ) = (&old.feed_forward, &new.feed_forward)
                    && source != target
                {
                    let retained = target
                        .iter()
                        .map(|slot| {
                            source
                                .binary_search_by_key(&slot.id, |slot| slot.id)
                                .map_err(|_| Error::Invalid("unknown source expert"))
                        })
                        .collect::<Result<std::sync::Arc<[_]>>>()?;
                    let prefix = if number == config.layers.len() {
                        "mtp".to_owned()
                    } else {
                        format!("layers.{number}")
                    };
                    for suffix in ["weight", "e_score_correction_bias"] {
                        let name = format!("{prefix}.mlp.gate.{suffix}");
                        rows.insert(ordinals[name.as_str()], retained.clone());
                    }
                }
            }
            Plan::mapped(
                &config,
                table
                    .iter()
                    .map(|spec| ordinals[spec.name.as_str()])
                    .zip(mapping),
                options.codec,
                options.shard_payload_bytes,
                &rows,
            )?
        };
        Self::for_plan(manifest, config, options, plan, sliced)
    }

    pub(crate) fn for_plan(
        manifest: &Manifest,
        config: Config,
        options: ExportOptions,
        plan: Plan,
        sliced: bool,
    ) -> Result<Self> {
        let mut runtime = crate::project_config(&config, options.codec)?;
        if sliced {
            runtime["nacre_slice"] = serde_json::json!({
                "index": crate::LOCAL_INDEX_FILE,
                "source_manifest": folder::MANIFEST_FILE,
                "local_derivative": true,
            });
        }
        let config_bytes = json_bytes(runtime)?;
        let mut lengths = BTreeMap::from([
            (folder::CONFIG_FILE.to_owned(), config_bytes.len() as u64),
            (
                folder::MANIFEST_FILE.to_owned(),
                u64::try_from(manifest.stats().encoded_bytes)
                    .map_err(|_| Error::Invalid("manifest size"))?,
            ),
            (
                folder::TENSOR_INDEX_FILE.to_owned(),
                plan.tensor_index.len() as u64,
            ),
        ]);
        lengths.extend(folder::tokenizer_lengths().map(|(name, length)| (name.to_owned(), length)));
        for (number, shard) in plan.shards.iter().enumerate() {
            lengths.insert(shard_name(number, plan.shards.len()), shard.length);
        }
        Ok(Self {
            config,
            plan,
            config_bytes,
            lengths,
        })
    }

    fn file_bytes(&self) -> u128 {
        self.lengths.values().map(|&len| u128::from(len)).sum()
    }
}

pub(crate) fn select(manifest: &Manifest, slice: &Slice, routes: &RoutingCounts) -> Result<Layout> {
    let source = manifest.config();
    let options = ExportOptions::new(Codec::F32);
    if *slice == Slice::Full {
        return Layout::new(manifest, source.clone(), options, false);
    }

    let mut ranked = Vec::new();
    for (number, layer) in source.layers.iter().chain([&source.mtp]).enumerate() {
        let number = u32::try_from(number).map_err(|_| Error::Invalid("layer index"))?;
        let mut enabled = match &layer.feed_forward {
            FeedForward::Dense { .. } => Vec::new(),
            FeedForward::Moe { slots, .. } => slots
                .iter()
                .copied()
                .filter(|slot| slot.enabled)
                .collect::<Vec<_>>(),
        };
        let count = |slot| routes.get(&(number, slot)).copied().unwrap_or(0);
        enabled.sort_unstable_by_key(|slot| (Reverse(count(slot.id)), slot.id));
        if matches!(slice, Slice::Domain { .. }) {
            let observed = enabled.iter().take_while(|slot| count(slot.id) > 0).count();
            enabled.truncate(observed.max(SELECTED_EXPERTS));
        }
        ranked.push(enabled);
    }

    let layout = |maximum: usize| {
        let compact = |number: usize, layer: &nacre_model::LayerConfig| {
            let mut layer = layer.clone();
            if let FeedForward::Moe { slots, .. } = &mut layer.feed_forward {
                *slots = ranked[number].iter().take(maximum).copied().collect();
                slots.sort_unstable_by_key(|slot| slot.id);
            }
            layer
        };
        let config = source.with_layers(
            source
                .layers
                .iter()
                .enumerate()
                .map(|(n, layer)| compact(n, layer))
                .collect(),
            compact(source.layers.len(), &source.mtp),
        );
        Layout::new(manifest, config, options, true)
    };

    match slice {
        Slice::Full => unreachable!(),
        Slice::Experts { count } => {
            let count = *count as usize;
            if count < SELECTED_EXPERTS
                || ranked
                    .iter()
                    .any(|slots| !slots.is_empty() && slots.len() < count)
            {
                return Err(Error::Invalid("expert count is infeasible"));
            }
            layout(count)
        }
        Slice::Domain { name } if !name.as_str().is_empty() && !routes.is_empty() => {
            layout(usize::MAX)
        }
        Slice::Domain { .. } => Err(Error::Invalid("domain requires routing measurements")),
        Slice::Fit { bytes } => {
            let mut best = layout(SELECTED_EXPERTS)?;
            let bytes = u128::from(*bytes);
            if best.file_bytes() > bytes {
                return Err(Error::Invalid("export byte budget is infeasible"));
            }
            let mut low = SELECTED_EXPERTS + 1;
            let mut high = ranked
                .iter()
                .map(Vec::len)
                .max()
                .unwrap_or(SELECTED_EXPERTS);
            while low <= high {
                let mid = low + (high - low) / 2;
                let candidate = layout(mid)?;
                if candidate.file_bytes() <= bytes {
                    best = candidate;
                    low = mid + 1;
                } else {
                    high = mid - 1;
                }
            }
            Ok(best)
        }
    }
}

pub fn preview(manifest: &Manifest, slice: &Slice, routes: &RoutingCounts) -> Result<Preview> {
    let layout = select(manifest, slice, routes)?;
    Ok(Preview {
        mapping: projection::layer_map(&layout.config)?.as_slice().to_vec(),
        file_bytes: layout.file_bytes(),
        weight_bytes: layout.plan.payload_bytes(),
        files: layout.lengths.len(),
        config: layout.config,
    })
}
