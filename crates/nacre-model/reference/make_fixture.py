#!/usr/bin/env python3
"""Offline nacre-tiny probe from Transformers v5.17.0's fp32 eager graph.

Run from the worktree using the supplied venv's python -I. All generated
files are confined to .local. The vocabulary matrices and every main/draft
logit row are retained, with logits written in bounded-size batches.
"""

import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
LOCAL = ROOT / ".local"
OUT = LOCAL / "fixtures"
CACHE = LOCAL / "cache"
for key in ("HF_HOME", "TORCH_HOME", "XDG_CACHE_HOME"):
    os.environ[key] = str(CACHE)
os.environ["HF_HUB_OFFLINE"] = "1"
sys.dont_write_bytecode = True

import torch
from safetensors.torch import save_file
import transformers
from transformers.models.glm5_next import modeling_glm5_next as ref
from transformers.models.glm5_next.configuration_glm5_next import Glm5NextTextConfig


def tiny_config():
    text = json.loads((LOCAL / "inputs" / "config.json").read_text(encoding="utf-8"))["text_config"]
    text.update(
        dtype="float32",
        hidden_size=16,
        num_hidden_layers=4,
        first_k_dense_replace=1,
        intermediate_size=48,
        moe_intermediate_size=16,
        n_routed_experts=12,
        num_attention_heads=2,
        num_key_value_heads=2,
        qk_head_dim=8,
        qk_nope_head_dim=8,
        v_head_dim=8,
        q_lora_rank=8,
        kv_lora_rank=8,
        index_n_heads=2,
        index_head_dim=8,
        layer_types=["linear_attention"] * 3 + ["deepseek_sparse_attention"],
        mlp_layer_types=["dense"] + ["sparse"] * 3,
        indexer_types=["full"] * 4,
        linear_attn_config={
            "num_heads": 2,
            "head_dim": 8,
            "gate_lower_bound": -5.0,
            "short_conv_kernel_size": 4,
            "kda_layers": [0, 1, 2],
            "full_attn_layers": [3],
        },
    )
    config = Glm5NextTextConfig.from_dict(text)
    config._attn_implementation = "eager"
    config._experts_implementation = "eager"
    config.use_cache = False
    assert config.linear_head_dim == 8 and config.linear_num_heads == 2
    assert config.index_kpool == 4 and config.index_topk == 2048
    return config


class Mtp(torch.nn.Module):
    """The spec's MTP residual path using Transformers' decoder components.

    Transformers ignores checkpoint layer 45, so this is a composition for
    comparing MTP arithmetic independently of Rust, not a vLLM MTP loader.
    """

    def __init__(self, config):
        super().__init__()
        h = config.hidden_size
        eps = config.rms_norm_eps
        self.enorm = ref.Glm5NextTextRMSNorm(h, eps)
        self.hnorm = ref.Glm5NextTextRMSNorm(h, eps)
        self.eh_proj = torch.nn.Linear(2 * h, h, bias=False)
        self.input_layernorm = ref.Glm5NextTextRMSNorm(h, eps)
        self.post_attention_layernorm = ref.Glm5NextTextRMSNorm(h, eps)
        # Layer 3 is sparse and has its own full indexer. No cache is reused.
        self.self_attn = ref.Glm5NextTextAttention(config, 3)
        self.mlp = ref.Glm5NextTextMoE(config)
        self.shared_head = torch.nn.Module()
        self.shared_head.norm = ref.Glm5NextTextRMSNorm(h, eps)

    def forward(self, embedding, hidden):
        x = self.eh_proj(torch.cat((self.enorm(embedding), self.hnorm(hidden)), dim=-1))
        mask = torch.ones(x.shape[:2], dtype=torch.bool)
        attn, _, _ = self.self_attn(self.input_layernorm(x), attention_mask=mask)
        x = x + attn
        x = x + self.mlp(self.post_attention_layernorm(x))
        return self.shared_head.norm(x)


@torch.no_grad()
def initialize(module):
    for name, value in module.state_dict().items():
        if name.endswith("norm.weight") or name.endswith("k_norm.weight"):
            value.normal_(mean=1.0, std=0.1)
        elif name.endswith("scale"):
            value.normal_(mean=0.5, std=0.1)
        elif name.endswith("e_score_correction_bias"):
            value.normal_(std=0.08)
        elif name.endswith("A_log") or name.endswith("dt_bias"):
            value.normal_(std=0.3)
        else:
            value.normal_(std=0.17)


def exported(state, prefix):
    """Undo the Transformers runtime packing and return checkpoint names."""
    result = {}

    def put(name, value):
        key = prefix + name
        assert key not in result, key
        result[key] = value.detach().contiguous().clone()

    for name, value in state.items():
        if ".attn_hc." in name or ".ffn_hc." in name:
            name = name.replace(".attn_hc.", ".hc_attn_").replace(".ffn_hc.", ".hc_ffn_")
        name = name.replace("forget_gate.", "")
        if name.endswith("self_attn.conv1d.weight"):
            parent = name.removesuffix("conv1d.weight")
            for head, conv in zip("qkv", value.chunk(3, dim=0)):
                put(parent + head + "_conv1d.weight", conv)
        elif name.endswith("mlp.experts.gate_up_proj"):
            parent = name.removesuffix("gate_up_proj")
            for expert, rows in enumerate(value):
                gate, up = rows.chunk(2, dim=0)
                put(f"{parent}{expert}.gate_proj.weight", gate)
                put(f"{parent}{expert}.up_proj.weight", up)
        elif name.endswith("mlp.experts.down_proj"):
            parent = name.removesuffix("down_proj")
            for expert, matrix in enumerate(value):
                put(f"{parent}{expert}.down_proj.weight", matrix)
        else:
            put(name, value)
    return result


def write_fp32(path, tensor):
    with path.open("wb") as handle:
        handle.write(tensor.detach().contiguous().numpy().astype("<f4", copy=False).tobytes())


def write_logits(path, head, hidden):
    with path.open("wb") as handle:
        for rows in hidden.split(32):
            logits = head(rows).contiguous()
            assert torch.isfinite(logits).all()
            handle.write(logits.numpy().astype("<f4", copy=False).tobytes())


@torch.inference_mode()
def main():
    assert transformers.__version__ == "5.17.0", transformers.__version__
    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)
    torch.manual_seed(20261218)
    torch.set_default_dtype(torch.float32)
    torch.set_float32_matmul_precision("highest")
    OUT.mkdir(parents=True, exist_ok=True)
    CACHE.mkdir(parents=True, exist_ok=True)
    manifest_path = OUT / "manifest.json"
    manifest_path.unlink(missing_ok=True)

    # The reference's prefill dispatch defaults to chunk KDA. Select its own
    # recurrent kernel for every prefill as the workbench requires.
    ref.chunk_kimi_delta_attention = ref.recurrent_kimi_delta_attention
    config = tiny_config()
    model = ref.Glm5NextTextModel(config).float().eval()
    mtp = Mtp(config).float().eval()
    head = torch.nn.Linear(config.hidden_size, config.vocab_size, bias=False).float().eval()
    initialize(model)
    initialize(mtp)
    initialize(head)
    # With two tiny index heads, opposite randomly seeded queries and head
    # weights prevent a broad zero-score plateau from ReLU. That makes the
    # long fixture exercise actual pool ranking without depending on torch's
    # unspecified topk tie ordering. Rust separately probes exact-score ties.
    for indexer in (model.layers[3].self_attn.indexer, mtp.self_attn.indexer):
        channels = config.index_head_dim
        indexer.wq_b.weight[channels:].copy_(-indexer.wq_b.weight[:channels])
        indexer.weights_proj.weight[1].copy_(-indexer.weights_proj.weight[0])
    assert model.config._attn_implementation == "eager"
    assert model.config._experts_implementation == "eager"

    weights = exported(model.state_dict(), "model.language_model.")
    weights.update(exported(mtp.state_dict(), "model.language_model.layers.4."))
    weights["lm_head.weight"] = head.weight.detach().clone()
    assert sum(value.numel() for value in weights.values()) == 5_020_566
    assert all(
        value.dtype == torch.float32 and torch.isfinite(value).all()
        for value in weights.values()
    )
    save_file(weights, str(OUT / "weights.safetensors"))
    print(f"wrote {len(weights)} tensors, 5,020,566 fp32 values", flush=True)

    # Unique IDs throughout both sequences, with a non-padded short prefix.
    token_ids = torch.randperm(config.vocab_size)[:2113]
    sequences = []
    for name, length in (("short", 64), ("long", 2113)):
        tokens = token_ids[:length].unsqueeze(0)
        print(f"running {name} ({length} tokens)", flush=True)
        hidden = model(
            input_ids=tokens,
            attention_mask=torch.ones_like(tokens, dtype=torch.bool),
            use_cache=False,
        ).last_hidden_state
        # Spec 01 (vLLM shifted input): the MTP embedding is zero at t=0;
        # h[0] and the first cache position are kept.
        embedding = model.embed_tokens(tokens[:, 1:]).clone()
        embedding[:, 0] = 0
        draft = mtp(embedding, hidden[:, :-1])
        hidden, draft = hidden.squeeze(0), draft.squeeze(0)
        assert hidden.shape == (length, config.hidden_size)
        assert draft.shape == (length - 1, config.hidden_size)
        assert torch.isfinite(hidden).all() and torch.isfinite(draft).all()
        write_fp32(OUT / f"{name}.hidden.f32", hidden)
        write_fp32(OUT / f"{name}.draft-hidden.f32", draft)
        write_logits(OUT / f"{name}.logits.f32", head, hidden)
        write_logits(OUT / f"{name}.draft-logits.f32", head, draft)
        sequences.append({"name": name, "tokens": tokens.squeeze(0).tolist()})
        print(f"wrote {name} hidden states and all main/draft logits", flush=True)

    manifest = {
        "format": 1,
        "transformers": transformers.__version__,
        "torch": torch.__version__,
        "sequences": sequences,
    }
    temporary_manifest = manifest_path.with_suffix(".json.tmp")
    temporary_manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    temporary_manifest.replace(manifest_path)
    print(f"complete: {manifest_path}", flush=True)


if __name__ == "__main__":
    main()
