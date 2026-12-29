//! Geometry of the full manifest for a checked release.

use nacre_model::{AttentionShape, FeedForward, LayerConfig};
use nacre_store::Manifest;

use super::capacity::Metrics;

pub(super) fn metrics(manifest: &Manifest, out: &mut Metrics) {
    config_metrics(manifest.config(), manifest.adapter_version(), out);
}

pub(super) fn config_metrics(
    config: &nacre_model::Config,
    adapter: Option<u16>,
    out: &mut Metrics,
) {
    out.push("model.H", config.h as u128, "channels");
    out.push("model.layers", config.layers.len() as u128, "layers");
    // Manifest 2 requires adapter 2. Format 1 has no block-local adapter.
    if let Some(version) = adapter {
        out.push("model.adapter-version", version.into(), "version");
    } else {
        out.not_applicable("model.adapter-version");
    }
    for (index, layer) in config.layers.iter().enumerate() {
        layer_metrics(out, format_args!("model.layer.{index}"), layer);
    }
    layer_metrics(out, format_args!("model.mtp"), &config.mtp);
}

fn layer_metrics(out: &mut Metrics, name: std::fmt::Arguments<'_>, layer: &LayerConfig) {
    out.push(format_args!("{name}.h"), layer.h as u128, "channels");
    let (width, allocated, enabled) = match &layer.feed_forward {
        FeedForward::Dense { width } => (*width, 0, 0),
        FeedForward::Moe { width, slots } => (
            *width,
            slots.len(),
            slots.iter().filter(|slot| slot.enabled).count(),
        ),
    };
    out.push(
        format_args!("{name}.feed-forward.width"),
        width as u128,
        "channels",
    );
    out.push(
        format_args!("{name}.experts.allocated"),
        allocated as u128,
        "slots",
    );
    out.push(
        format_args!("{name}.experts.enabled"),
        enabled as u128,
        "slots",
    );
    out.flag(format_args!("{name}.bypass"), layer.bypass);
    match layer.shape {
        AttentionShape::Linear { b, c } => {
            out.flag(format_args!("{name}.attention.linear"), true);
            for (dimension, value, unit) in [
                ("b", b as u128, "heads"),
                ("c", c as u128, "channels"),
                ("r", b as u128 * c as u128, "channels"),
            ] {
                out.push(format_args!("{name}.attention.{dimension}"), value, unit);
            }
        }
        AttentionShape::Sparse {
            a,
            u,
            w,
            q,
            k,
            j,
            i,
        } => {
            out.flag(format_args!("{name}.attention.sparse"), true);
            for (dimension, value, unit) in [
                ("a", a, "heads"),
                ("u", u, "channels"),
                ("w", w, "channels"),
                ("q", q, "channels"),
                ("k", k, "channels"),
                ("j", j, "heads"),
                ("i", i, "channels"),
            ] {
                out.push(
                    format_args!("{name}.attention.{dimension}"),
                    value as u128,
                    unit,
                );
            }
        }
    }
}
