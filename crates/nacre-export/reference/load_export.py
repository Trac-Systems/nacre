#!/usr/bin/env python3
"""Compare B9's F32 and dequantized FP8 folders with Rust fp32 logits.

Run outside the sandbox with the repository's pinned Transformers/PyTorch
venv, after the ignored Rust write_reference_fixture test. All checkpoint
loading is offline and the reference uses the CPU eager recurrent KDA path.
"""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_FIXTURE = ROOT / ".local" / "export-reference"
for key in ("HF_HOME", "TORCH_HOME", "XDG_CACHE_HOME"):
    os.environ[key] = str(ROOT / ".local" / "cache")
os.environ["HF_HUB_OFFLINE"] = "1"
sys.dont_write_bytecode = True

import torch
from safetensors.torch import load_file
import transformers
from transformers.models.glm5_next import modeling_glm5_next as ref
from transformers.models.glm5_next.configuration_glm5_next import Glm5NextTextConfig


def mtp_class():
    # Reuse the fp32 workbench's independent composition of the Transformers
    # MTP components. Transformers' main text model ignores the last layer.
    source = ROOT / "crates" / "nacre-model" / "reference" / "make_fixture.py"
    spec = importlib.util.spec_from_file_location("nacre_model_reference", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.Mtp


def check_uniform_tiny(folder, config):
    """Reject flags/true widths that these stock eager modules cannot honor."""
    manifest = (folder / "manifest.nbe").read_bytes()
    if len(manifest) < 5 or manifest[:4] != b"\x01\x00\x01\x00":
        raise ValueError("reference loader requires manifest format 1, the tiny profile, and the pinned tokenizer")
    cursor = 4

    def take(count):
        nonlocal cursor
        data = manifest[cursor:cursor + count]
        if len(data) != count:
            raise ValueError("truncated manifest layout")
        cursor += count
        return data

    def varint():
        value = 0
        for i in range(10):
            byte = take(1)[0]
            if i == 9 and byte > 1:
                raise ValueError("invalid manifest count")
            value |= (byte & 127) << (7 * i)
            if byte < 128:
                if i and byte == 0:
                    raise ValueError("noncanonical manifest count")
                return value
        raise ValueError("invalid manifest count")

    n = varint()
    if n != 4 or config["num_hidden_layers"] != n or config["hidden_size"] != 16:
        raise ValueError("reference loader requires the four-layer tiny fixture")
    for layer in range(n + 1):
        bypass = take(1)[0]
        width = int.from_bytes(take(4), "little")
        count = varint()
        dense = layer < config["first_k_dense_replace"]
        expected_width = config["intermediate_size" if dense else "moe_intermediate_size"]
        expected_count = 0 if dense else config["n_routed_experts"]
        if bypass or count != expected_count or width != expected_width or count > 65536:
            raise ValueError("eager reference needs uniform widths, full rows and no bypass")
        last_slot = -1
        for _ in range(count):
            slot = int.from_bytes(take(4), "little")
            enabled = take(1)[0]
            if enabled != 1 or slot <= last_slot:
                raise ValueError("eager reference needs every allocated row enabled")
            last_slot = slot
    return manifest


def read_checkpoint(folder):
    index = json.loads((folder / "model.safetensors.index.json").read_text())
    weights = index["weight_map"]
    state = {}
    for filename in sorted(set(weights.values())):
        path = folder / filename
        if path.name != filename or path.is_symlink() or not filename.endswith(".safetensors"):
            raise ValueError(f"invalid shard path: {filename}")
        shard = load_file(str(path), device="cpu")
        expected = {name for name, file in weights.items() if file == filename}
        if set(shard) != expected or set(shard).intersection(state):
            raise ValueError(f"shard does not match tensor index: {filename}")
        state.update(shard)
    return state


def dequantize(state, config):
    """Convert block-scaled F8_E4M3 to contiguous FP32 before packing."""
    quant = config.get("quantization_config")
    if quant:
        assert quant["fmt"] == "e4m3"
        assert quant["activation_scheme"] == "dynamic"
        assert quant["quant_method"] == "fp8"
        assert quant["weight_block_size"] == [128, 128]
    result = {}
    scales_used = set()
    for name, value in state.items():
        if name.endswith(".weight_scale_inv"):
            continue
        if value.dtype == torch.float8_e4m3fn:
            if not quant or value.ndim != 2 or not name.endswith(".weight"):
                raise ValueError(f"unexpected FP8 tensor: {name}")
            scale_name = name.removesuffix(".weight") + ".weight_scale_inv"
            scale = state[scale_name]
            rows, cols = value.shape
            assert scale.dtype == torch.float32
            assert scale.shape == ((rows + 127) // 128, (cols + 127) // 128)
            assert torch.isfinite(scale).all() and (scale > 0).all()
            expanded = scale.repeat_interleave(128, 0).repeat_interleave(128, 1)
            result[name] = (value.float() * expanded[:rows, :cols]).contiguous()
            scales_used.add(scale_name)
        elif value.dtype == torch.float32:
            result[name] = value.contiguous()
        else:
            raise ValueError(f"unexpected dtype {value.dtype} for {name}")
    if scales_used != {name for name in state if name.endswith(".weight_scale_inv")}:
        raise ValueError("unmatched FP8 scale")
    if bool(scales_used) != bool(quant):
        raise ValueError("FP8 config/checkpoint mismatch")
    assert all(torch.isfinite(value).all() for value in result.values())
    print(f"  {len(result)} matrices/tensors; {len(scales_used)} dequantized matrices", flush=True)
    return result


def pack_runtime(state, expert_count):
    """Map export tensor names to reference model and MTP state names."""
    result = {}
    conv = {}
    experts = {}

    def put(name, value):
        if name in result:
            raise ValueError(f"duplicate runtime tensor {name}")
        result[name] = value.contiguous()

    for name, value in state.items():
        prefix, expert_marker, tail = name.partition("mlp.experts.")
        if expert_marker:
            row, proj = tail.split(".", 1)
            key = prefix + expert_marker
            assert proj in ("gate_proj.weight", "up_proj.weight", "down_proj.weight")
            group = experts.setdefault(key, {})
            entry = (int(row), proj)
            if entry in group:
                raise ValueError(f"duplicate expert row: {name}")
            group[entry] = value
            continue
        if any(name.endswith(f"self_attn.{qkv}_conv1d.weight") for qkv in "qkv"):
            parent, separator, suffix = name.partition("self_attn.")
            assert separator and suffix[0] in "qkv"
            conv.setdefault(parent + separator, {})[suffix[0]] = value
            continue
        name = name.replace("hc_attn_", "attn_hc.").replace("hc_ffn_", "ffn_hc.")
        parent, separator, suffix = name.partition("self_attn.")
        if separator and suffix in ("f_a_proj.weight", "f_b_proj.weight", "dt_bias", "A_log"):
            name = parent + separator + "forget_gate." + suffix
        put(name, value)
    for parent, qkv in conv.items():
        if set(qkv) != set("qkv"):
            raise ValueError(f"missing split conv1d tensor: {parent}")
        put(parent + "conv1d.weight", torch.cat([qkv[q] for q in "qkv"], dim=0))
    for parent, group in experts.items():
        expected = {(row, proj) for row in range(expert_count) for proj in (
            "gate_proj.weight", "up_proj.weight", "down_proj.weight"
        )}
        if set(group) != expected:
            raise ValueError(f"expert geometry mismatch: {parent}")
        put(parent + "gate_up_proj", torch.stack([
            torch.cat([group[row, "gate_proj.weight"], group[row, "up_proj.weight"]], dim=0)
            for row in range(expert_count)
        ]))
        put(parent + "down_proj", torch.stack([
            group[row, "down_proj.weight"] for row in range(expert_count)
        ]))
    return result


@torch.inference_mode()
def load_export(folder, tokens, expected_codec):
    config_json = json.loads((folder / "config.json").read_text())
    manifest = check_uniform_tiny(folder, config_json)
    assert config_json["architectures"] == ["Glm5NextForCausalLM"]
    assert config_json["model_type"] == "glm5_next_text"
    assert config_json["dtype"] == ("float32" if expected_codec == "f32" else "bfloat16")
    assert ("quantization_config" in config_json) == (expected_codec == "fp8")
    disk = dequantize(read_checkpoint(folder), config_json)
    # Instantiate the text model directly, with no nonexistent vision tower
    # and no automatic quantization loader. Everything is now FP32.
    config_json.pop("quantization_config", None)
    config_json["dtype"] = "float32"
    config = Glm5NextTextConfig.from_dict(config_json)
    config._attn_implementation = "eager"
    config._experts_implementation = "eager"
    config.use_cache = False
    assert config.linear_head_dim == 8 and config.linear_num_heads == 2
    model = ref.Glm5NextTextModel(config).float().eval()
    mtp = mtp_class()(config).float().eval()
    head = torch.nn.Linear(config.hidden_size, config.vocab_size, bias=False).float().eval()
    head.load_state_dict({"weight": disk.pop("lm_head.weight")}, strict=True)
    main_state = {}
    draft_state = {}
    prefix = "model.language_model."
    mtp_prefix = f"layers.{config.num_hidden_layers}."
    for name, value in disk.items():
        if not name.startswith(prefix):
            raise ValueError(f"unexpected checkpoint name {name}")
        name = name.removeprefix(prefix)
        if name.startswith(mtp_prefix):
            draft_state[name.removeprefix(mtp_prefix)] = value
        else:
            main_state[name] = value
    model.load_state_dict(pack_runtime(main_state, config.n_routed_experts), strict=True)
    mtp.load_state_dict(pack_runtime(draft_state, config.n_routed_experts), strict=True)
    token_ids = torch.tensor([tokens], dtype=torch.long)
    hidden = model(input_ids=token_ids, attention_mask=torch.ones_like(token_ids, dtype=torch.bool),
                   use_cache=False).last_hidden_state
    embedding = model.embed_tokens(token_ids[:, 1:]).clone()
    # Spec 01: first draft pair keeps h[0] and local position zero, but uses
    # zero for the first embedding, then uses each real next-token embedding.
    embedding[:, 0] = 0
    draft = mtp(embedding, hidden[:, :-1])
    return manifest, head(hidden.squeeze(0)), head(draft.squeeze(0))


def read_logits(path, rows, vocab):
    if path.stat().st_size != rows * vocab * 4 or sys.byteorder != "little":
        raise ValueError(f"incorrect raw little-endian logit file: {path}")
    return torch.from_file(str(path), shared=False, size=rows * vocab,
                           dtype=torch.float32).reshape(rows, vocab)


def compare(label, actual, expected):
    assert actual.shape == expected.shape
    assert torch.isfinite(actual).all() and torch.isfinite(expected).all()
    error = (actual - expected).abs()
    # The denominator floor is explicit, so a near-zero reference logit has
    # a well-defined reported relative difference. Also show L-infinity drift.
    relative = error / expected.abs().clamp_min(1e-6)
    agreement = (actual.argmax(-1) == expected.argmax(-1)).sum().item()
    print(f"{label}: max_relative={relative.max().item():.9g} "
          f"max_abs={error.max().item():.9g} "
          f"relative_linf={error.max().item() / max(expected.abs().max().item(), 1e-6):.9g} "
          f"greedy_ids={agreement}/{actual.shape[0]}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", nargs="?", type=Path, default=DEFAULT_FIXTURE)
    args = parser.parse_args()
    fixture = args.fixture.resolve()
    assert transformers.__version__ == "5.17.0", transformers.__version__
    assert torch.__version__.split("+", 1)[0] == "2.16.0", torch.__version__
    print(f"Transformers {transformers.__version__}, PyTorch {torch.__version__}", flush=True)
    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)
    torch.set_default_dtype(torch.float32)
    torch.set_float32_matmul_precision("highest")
    ref.chunk_kimi_delta_attention = ref.recurrent_kimi_delta_attention
    metadata = json.loads((fixture / "reference.json").read_text())
    assert metadata["format"] == 1 and len(metadata["tokens"]) > 1
    tokens, vocab = metadata["tokens"], metadata["vocab_size"]
    main_logits = read_logits(fixture / "main.logits.f32", len(tokens), vocab)
    mtp_logits = read_logits(fixture / "mtp.logits.f32", len(tokens) - 1, vocab)
    print("Loading F32 export", flush=True)
    manifest, f32_main, f32_mtp = load_export(fixture / "f32", tokens, "f32")
    compare("F32 main vs Rust", f32_main, main_logits)
    compare("F32 MTP vs Rust", f32_mtp, mtp_logits)
    print("Loading FP8 export (FP32 dequantized weights)", flush=True)
    fp8_manifest, fp8_main, fp8_mtp = load_export(fixture / "fp8", tokens, "fp8")
    assert fp8_manifest == manifest
    compare("FP8 main vs Rust", fp8_main, main_logits)
    compare("FP8 MTP vs Rust", fp8_mtp, mtp_logits)
    compare("FP8 main vs Transformers F32", fp8_main, f32_main)
    compare("FP8 MTP vs Transformers F32", fp8_mtp, f32_mtp)


if __name__ == "__main__":
    main()
