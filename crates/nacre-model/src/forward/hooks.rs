//! Borrowed, streaming observations of the approximate fp32 workbench.

use crate::Result;

/// The borrowed payload of one approximate activation event. Floats use the
/// forward's native row-major layout (head channels contiguous). Indices use
/// numeric position, pool or stable expert ID as documented by the event name.
#[derive(Clone, Copy, Debug)]
pub enum ActivationValues<'a> {
    Floats(&'a [f32]),
    Indices(&'a [usize]),
}

/// One intermediate at a position in the unpadded sequence (including MTP
/// position zero). `scope` is the logical block/module prefix, including the
/// expert ID for a routed expert. `head` is set for per-head observations.
/// Values are only borrowed for the duration of the callback. A consumer can
/// filter by scope, name, position or head before copying any data.
///
/// Event names ending in a weight tensor's suffix identify its **projection
/// output**. The other events use these logical scopes and layouts (dimensions
/// from spec 01 and the effective Config):
///
/// - `main`: `embedding` [H], `initial_streams` [4,H], `stream_mean` [H],
///   `hidden` [H], `logits` [V]. The main head can be applied row by row.
/// - `layers.l.attn` and `layers.l.ffn`: `streams_in`, `normalized_streams`
///   [4,H], `mix_logits` [24], `pre`, `post` [4], `mix_matrix` [4,4]
///   (source, destination), `collapsed`, `input` [H]. The parent block emits
///   `attention_output`, `feed_forward_output` [H], and
///   `post_attention_streams`, `output_streams` or `bypassed_streams` [4,H].
/// - Linear `self_attn`: `q_conv_pre_silu`, `k_conv_pre_silu`,
///   `v_conv_pre_silu`, `q_conv`, `k_conv`, `v_conv` [R], `beta` [B], `heads`
///   [R]. Per head: `query`, `key`, `value`, `forget_gate`, `decays`, `memory`,
///   `delta`, `read`, `normalized_read`, `output_gate`, `head_output` [C];
///   `previous_state`, `decayed_state`, `state` [C,C] (key, value).
/// - Sparse `self_attn`: `query_latent` [Q], `kv_latent` [K], `heads` [A,W];
///   per head `attention_scores`, `attention_probabilities` aligned with
///   `indexer.selected_positions`, and `head_output` [W]. The `kv_b_proj.weight`
///   output is [A,U+W], split into key and value within each head.
/// - Sparse `self_attn.indexer`: `key` [I], `head_weights` [J]; for each
///   newly completed pool, at its final token, `pool_logits`,
///   `pool_probabilities` [I,4], `pooled_key` [I]. `pool_similarities` has
///   shape [visible complete pools,J], `pool_scores` has one score per
///   visible complete pool, both in pool order. `selected_pools` and
///   `selected_positions` are ascending numeric indices, including the
///   visible tail in the latter.
/// - MoE `mlp`: `router_slot_ids` identifies the packed rows of `router_scores`,
///   `router_enabled_ids` identifies the corresponding `router_ranking_scores`,
///   `router_selected_ids` gives the winning stable IDs in increasing order.
///   Each selected `mlp.experts.e` emits its scalar `router_coefficient`.
/// - Dense `mlp`, routed `mlp.experts.e` and `mlp.shared_experts`:
///   `input` [H], `swiglu` [intermediate width], plus all three projections.
/// - `mtp`: `embedding` [H] (zero at position zero), `main_hidden` [H],
///   `fusion_input` [2H], `attention_input`, `attention_output`,
///   `post_attention_residual`, `feed_forward_input`, `feed_forward_output`,
///   `output_residual`, `hidden` [H], `logits` [V]. Its sparse attention and
///   MoE use the same submodule events described above.
///
/// Events follow actual execution order, which need not interleave all
/// operations by token. Consumers must index by the provided position.
#[derive(Clone, Copy, Debug)]
pub struct Activation<'a> {
    pub scope: &'a str,
    pub name: &'a str,
    pub position: usize,
    pub head: Option<usize>,
    pub values: ActivationValues<'a>,
}

pub(super) type Observer<'a> = dyn Fn(Activation<'_>) -> Result<()> + 'a;
