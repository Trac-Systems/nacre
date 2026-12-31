"""The three attempt methods and their export to EditPayload operations.

gradient      AdamW on the selected regions, exported as Replace (changed row
              spans) or LowRankAdd (truncated SVD of the change) per tensor.
grow          neutral structural steps (Widen, Allocate+Enable, AddLayer+ClearBypass)
              with function-preserving initialization of the new capacity, then
              gradient training of that capacity and the selected regions.
weight-space  one closed-form ridge least-squares update per selected linear
              map, fitted on its input activations and output gradients and
              truncated to low rank; the step size is chosen on validation windows.
"""
import fnmatch
import math
import os
import time

import numpy as np
import torch

import apply as applying
import edit
import forward
import layout
from data import Refused

GAIN_SUFFIXES = ("norm.weight", "layernorm.weight")


class OutOfBudget(Exception):
    """Exit code 3."""


class NoGain(Exception):
    """Exit code 4."""


def device_for(name=None):
    """The training device, with deterministic kernels and no TF32 (MPS may still be nondeterministic)."""
    os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
    torch.use_deterministic_algorithms(True, warn_only=True)
    torch.backends.cuda.matmul.allow_tf32 = False
    torch.backends.cudnn.allow_tf32 = False
    if name:
        return torch.device(name)
    if torch.cuda.is_available():
        return torch.device("cuda")
    if torch.backends.mps.is_available():
        return torch.device("mps")
    return torch.device("cpu")


class Budget:
    def __init__(self, value, device):
        value = {} if value is None else value
        if not isinstance(value, dict):
            raise Refused("budget must be an object")
        unknown = set(value) - {"seconds", "steps", "memory_gb"}
        if unknown:
            raise Refused(f"unsupported budget fields {sorted(unknown)}")
        seconds, steps, memory = value.get("seconds", 3600), value.get("steps", 1000), value.get("memory_gb", 36)
        if (type(steps) is not int or steps <= 0
                or any(type(n) not in (int, float) or not 0 < n < math.inf for n in (seconds, memory))):
            raise Refused("budget values must be finite and positive, and steps must be an integer")
        self.seconds, self.steps, self.memory = float(seconds), steps, float(memory) * 1e9
        if not math.isfinite(self.memory):
            raise Refused("memory budget must be finite")
        self.device = device
        self.start = time.monotonic()
        # The memory calls need an indexed device; a bare "cuda" means the current one.
        self.cuda = None
        if device.type == "cuda":
            index = device.index if device.index is not None else torch.cuda.current_device()
            self.cuda = torch.device("cuda", index)
            total = torch.cuda.get_device_properties(self.cuda).total_memory
            torch.cuda.set_per_process_memory_fraction(min(1.0, self.memory / total), self.cuda)
            torch.cuda.reset_peak_memory_stats(self.cuda)

    def limit_memory(self, limit):
        if limit < self.memory:
            self.memory = limit
            if self.cuda is not None:
                total = torch.cuda.get_device_properties(self.cuda).total_memory
                torch.cuda.set_per_process_memory_fraction(min(1.0, self.memory / total), self.cuda)

    def elapsed(self):
        return time.monotonic() - self.start

    def expired(self):
        return self.elapsed() >= self.seconds

    def check(self):
        if self.expired():
            raise OutOfBudget("the attempt exhausted its time budget")
        self.check_measured()

    def require(self, estimate, what):
        if estimate > self.memory:
            raise OutOfBudget(f"{what} needs about {estimate / 1e9:.1f} GB, budget {self.memory / 1e9:.1f} GB")

    def measured(self):
        if self.device.type == "cuda":
            return torch.cuda.max_memory_allocated(self.cuda)
        if self.device.type == "mps":
            return torch.mps.driver_allocated_memory()
        return 0

    def check_measured(self):
        used = self.measured()
        if used > self.memory:
            raise OutOfBudget(f"measured {used / 1e9:.1f} GB above the budget {self.memory / 1e9:.1f} GB")


def memory_terms(config, table):
    """Bytes for the model, for each token, and for attention per token and position."""
    model_bytes = 4 * sum(math.prod(shape) for _, shape in table)
    per_token = 3 * 4 * config.V  # logits, softmax and gradient
    per_position = 0
    for layer in config.layers:
        if layer.kind == "linear":
            b, c = layer.shape["b"], layer.shape["c"]
            per_token += 4 * (3 * b * c * c + 24 * b * c)  # stored recurrent states and projections
        else:
            a = layer.shape["a"]
            per_position += 4 * 3 * a
            per_token += 4 * 4 * a * (layer.shape["u"] + layer.shape["w"])
        width = layer.ff["width"] * (9 if layer.ff["type"] == "moe" else 1)
        per_token += 4 * (6 * width + 64 * config.H)
    return model_bytes, per_token, per_position


def memory_estimate(config, trainable_cells, batch, length):
    """Bytes for the model, trainable copies, gradients, AdamW moments, checkpoint and activations."""
    model_bytes, per_token, per_position = memory_terms(config, layout.tensor_table(config))
    return model_bytes + 20 * trainable_cells + batch * length * (per_token + length * per_position)


def validation_workspace(config, length, device):
    model, token, position = memory_terms(config, layout.tensor_table(config))
    return (model if device.type != "cpu" else 0) + length * (token + length * position)


# Region selection.
def select(model, regions):
    """Plan regions -> {logical name: row span or None (whole tensor)}.

    A region is a glob over logical names ("lm_head.weight", "layers.*.mlp.*")
    or {"tensor": glob, "rows": [lo, hi]}.
    """
    if not isinstance(regions, list):
        raise Refused("regions must be a list")
    names = [n for n, _ in layout.tensor_table(model.config)]
    chosen = {}
    for region in regions:
        if isinstance(region, str):
            pattern, rows = region, None
        elif isinstance(region, dict):
            unknown = set(region) - {"tensor", "rows"}
            if unknown or "tensor" not in region:
                raise Refused(f"unsupported region fields {sorted(unknown) or ['tensor missing']}")
            pattern, rows = region["tensor"], region.get("rows")
        else:
            raise Refused("region must be a string or an object")
        matched = [n for n in names if fnmatch.fnmatchcase(n, pattern) and not n.startswith("mtp.")]
        if not matched:
            raise Refused(f"region {pattern} matches no main-path tensor")
        for name in matched:
            full = (0, model.tensors[name].shape[0])
            span = None
            if rows is not None:
                lo, hi = rows
                if not 0 <= lo < hi <= full[1]:
                    raise Refused(f"rows {rows} outside {name}")
                span = (int(lo), int(hi))
            if name in chosen and (chosen[name] or full) != (span or full):
                raise Refused(f"conflicting row selections for {name}: select one row span per tensor")
            if name not in chosen or span is not None:
                chosen[name] = span
    return chosen


VOCABULARY_TENSORS = ("embed_tokens.weight", "lm_head.weight")


DEFAULT_INIT_STD = 0.02
EARLY_STOP_DEFAULTS = {"eval_every": 50, "patience": 6, "min_delta": 0.001}


def init_scale(value=DEFAULT_INIT_STD):
    if type(value) not in (int, float) or not 0 < value <= 1:
        raise Refused("init_std must be finite and in (0,1]")
    return float(value)


def initialize_zero(params, names, std, generator, seen=None):
    """Break the zero saddle: all-zero trainable tensors get small random values, gains get one.

    Vocabulary tables initialize only the rows of tokens seen in the training data.
    """
    std = init_scale(std)
    for name in names:
        t = params[name]
        if bool((t == 0).all()) and name in VOCABULARY_TENSORS and seen is not None:
            rows = torch.from_numpy(seen.astype(np.int64))
            t[rows] = torch.randn(len(rows), t.shape[1], generator=generator) * min(std, 1.0 / math.sqrt(t.shape[1]))
            continue
        if bool((t == 0).all()):
            if name.endswith(GAIN_SUFFIXES):
                t.fill_(1.0)
            elif not (name.endswith("e_score_correction_bias") or name.endswith("dt_bias")
                      or name.endswith("A_log") or name.endswith("_base") or name.endswith("k_norm.bias")):
                fan_in = t.shape[-1] if t.dim() > 1 else 1
                t.copy_(torch.randn(t.shape, generator=generator) * min(std, 1.0 / math.sqrt(fan_in)))


def mean_loss(config, params, batch, quant):
    return forward.token_losses(config, params, batch, quant).mean()


def fragment_batches(windows, batch_size):
    """Batch equal-length fragments without padding or carrying prefix state."""
    groups = {}
    for window, records in enumerate(windows):
        for record in records:
            length = len(record)
            group = groups.setdefault(length, [])
            group.append((window, record))
            if len(group) == batch_size:
                yield _fragment_batch(group)
                group.clear()
    for group in groups.values():
        if group:
            yield _fragment_batch(group)


def _fragment_batch(group):
    indices, rows = zip(*group, strict=True)
    return indices, torch.from_numpy(np.stack(rows, dtype=np.int64))


@torch.no_grad()
def indexed_loss_sums(config, tensors, windows, device, quant=True, chunk=4, *, budget=None):
    params = {k: v.to(device) for k, v in tensors.items()}
    sums = [0.0] * len(windows)
    for indices, batch in fragment_batches(windows, chunk):
        if budget is not None and budget.expired():
            return None
        # MPS has no float64: sum each window on the CPU (the same values).
        losses = forward.token_losses(config, params, batch.to(device), quant).cpu().double().sum(1).tolist()
        if budget is not None:
            budget.check_measured()
        for i, loss in zip(indices, losses, strict=True):
            sums[i] += loss
    return None if budget is not None and budget.expired() else sums


@torch.no_grad()
def window_losses(config, tensors, windows, device, quant=True, chunk=4):
    """Per-position losses [windows, positions] on the CPU (float64)."""
    params = {k: v.to(device) for k, v in tensors.items()}
    rows = [forward.token_losses(config, params, windows[i:i + chunk].to(device), quant).cpu().double()
            for i in range(0, windows.shape[0], chunk)]
    return torch.cat(rows)


@torch.no_grad()
def evaluate_windows(config, tensors, windows, device, quant=True, chunk=4, *, budget=None):
    """Mean loss in nats, or None if the budget expires during the comparison."""
    if not isinstance(windows, torch.Tensor):
        count = sum(len(row) - 1 for window in windows for row in window)
        sums = indexed_loss_sums(config, tensors, windows, device, quant, chunk, budget=budget)
        return None if sums is None else sum(sums) / count
    params = {k: v.to(device) for k, v in tensors.items()}
    total, count = 0.0, 0
    for i in range(0, windows.shape[0], chunk):
        if budget is not None and budget.expired():
            return None
        losses = forward.token_losses(config, params, windows[i:i + chunk].to(device), quant)
        total += float(losses.detach().cpu().double().sum())
        count += losses.numel()
        if budget is not None:
            budget.check_measured()
    return None if budget is not None and budget.expired() else total / max(count, 1)


def gradient_train(model, selection, mixture, hyper, budget, device, extra_trainable=(), log=None, *,
                   validation=None, reserved=0):
    """Train selected tensors and return the best validated checkpoint on the CPU."""
    lr = float(hyper.get("lr", 1e-3))
    batch = int(hyper.get("batch", 8))
    quant = bool(hyper.get("quant", False))
    clip = float(hyper.get("clip", 1.0))
    decay = float(hyper.get("weight_decay", 0.0))
    warmup = int(hyper.get("warmup", 20))
    init_std = init_scale(hyper.get("init_std", DEFAULT_INIT_STD))
    early_stop = EARLY_STOP_DEFAULTS | hyper
    eval_every, patience, min_delta = (early_stop[k] for k in ("eval_every", "patience", "min_delta"))
    extra_trainable = set(extra_trainable)
    for name in extra_trainable & selection.keys():
        if selection[name] not in (None, (0, model.tensors[name].shape[0])):
            raise Refused("a row span cannot restrict a tensor trained as new capacity")
    names = sorted(set(selection) | extra_trainable)
    cells = sum(model.tensors[n].numel() for n in names)
    # A batch over the memory budget is halved until it fits: the same data, fewer windows per step.
    planned = batch
    while batch > 1 and reserved + memory_estimate(model.config, cells, batch, mixture.length) > budget.memory:
        batch //= 2
    if log and batch != planned:
        log(f"batch {planned} -> {batch} to fit the memory budget")
    budget.require(reserved + memory_estimate(model.config, cells, batch, mixture.length), "training")
    if validation is None:
        validation = mixture.fixed(hyper.get("validation_windows", 8))
    generator = torch.Generator().manual_seed(int(hyper.get("_seed", 0)))
    base = model.tensors
    params = dict(base)
    for n in names:
        params[n] = base[n].clone()
    vocab_rows = hyper.get("vocab_rows", "seen")
    initialize_zero(params, names, init_std, generator, mixture.seen if vocab_rows == "seen" else None)
    for name, rows in selection.items():
        if rows is not None:
            lo, hi = rows
            params[name][:lo].copy_(base[name][:lo])
            params[name][hi:].copy_(base[name][hi:])
    params = {k: v.to(device) for k, v in params.items()}
    trainable = [params[n].requires_grad_(True) for n in names]
    masks = {}
    for n in names:
        rows = selection.get(n)
        if rows is not None:
            m = torch.zeros(params[n].shape[0], 1, device=device)
            m[rows[0]:rows[1]] = 1
            masks[n] = m.reshape(-1, *([1] * (params[n].dim() - 1)))
        elif n in VOCABULARY_TENSORS and vocab_rows == "seen":
            # Only rows of tokens in the data change; the rest keep their exact bits.
            m = torch.zeros(params[n].shape[0], 1, device=device)
            m[torch.from_numpy(mixture.seen.astype(np.int64)).to(device)] = 1
            masks[n] = m
    # Masked tensors take AdamW's decoupled decay and the value clamp on
    # their selected rows only, so every other row keeps its exact bits.
    selected = {n: torch.nonzero(masks[n].reshape(-1)).reshape(-1) for n in masks}
    groups = [{"params": [params[n] for n in names if n not in masks], "weight_decay": decay},
              {"params": [params[n] for n in names if n in masks], "weight_decay": 0.0}]
    opt = torch.optim.AdamW([group for group in groups if group["params"]], lr=lr, betas=(0.9, 0.999), eps=1e-8)
    steps = budget.steps
    completed = 0
    first_loss = last_loss = None
    best = None
    best_step = stale = 0
    best_loss = patience_loss = math.inf
    stop_reason = "budget"
    for step in range(1, steps + 1):
        if budget.expired():
            break
        scale = min(1.0, step / max(warmup, 1)) * (0.1 + 0.9 * 0.5 * (1 + math.cos(math.pi * (step - 1) / steps)))
        for group in opt.param_groups:
            group["lr"] = lr * scale
        opt.zero_grad(set_to_none=True)
        windows = mixture.batch(batch)
        if isinstance(windows, torch.Tensor):
            loss = mean_loss(model.config, params, windows.to(device), quant)
            loss.backward()
            measured_loss = float(loss.detach())
        else:
            count = sum(len(row) - 1 for window in windows for row in window)
            measured_loss = 0.0
            for _, rows in fragment_batches(windows, batch):
                loss = forward.token_losses(model.config, params, rows.to(device), quant).sum() / count
                loss.backward()
                measured_loss += float(loss.detach())
        for n in names:
            if n in masks and params[n].grad is not None:
                params[n].grad.mul_(masks[n])
        torch.nn.utils.clip_grad_norm_(trainable, clip)
        with torch.no_grad():
            if decay:
                for n, m in masks.items():
                    # 1 on unselected rows; AdamW's factor 1 - lr*decay on selected rows.
                    params[n].mul_(1 - m + m * (1 - lr * scale * decay))
            opt.step()
            for n in names:
                t = params[n]
                if n in selected:
                    rows = selected[n]
                    t.index_copy_(0, rows, t.index_select(0, rows).clamp_(-16.0, 16.0))
                else:
                    t.clamp_(-16.0, 16.0)
        budget.check_measured()
        if step == 1:
            first_loss = measured_loss
        completed, last_loss = step, measured_loss
        if log and ((step - 1) % 10 == 0 or step == steps):
            log(f"step {step - 1} loss {measured_loss:.4f} elapsed {budget.elapsed():.0f}s")
        if step % eval_every and step != steps:
            continue
        opt.zero_grad(set_to_none=True)
        loss = evaluate_windows(model.config, params, validation, device, True, min(batch, 4), budget=budget)
        if loss is None:
            break
        if not math.isfinite(loss):
            raise Refused("training validation loss is nonfinite")
        last_validation_loss = loss
        if log:
            log(f"step {step} validation loss {loss:.5f}")
        if loss < best_loss:
            best_step, best_loss = step, loss
            if best is None:
                best = {n: params[n].detach().to("cpu", copy=True) for n in names}
            else:
                for n, saved in best.items():
                    saved.copy_(params[n].detach())
        # Save any strict improvement, even when it is too small to reset patience.
        if loss < patience_loss and patience_loss - loss >= min_delta:
            patience_loss, stale = loss, 0
        else:
            stale += 1
        if stale >= patience and step < steps:
            stop_reason = "plateau"
            break
    if best is None:
        raise OutOfBudget("training time expired before a validation checkpoint completed")
    for n, rows in selected.items():
        if n in extra_trainable:
            continue
        keep = torch.ones(best[n].shape[0], dtype=torch.bool)
        keep[rows.cpu()] = False
        if not torch.equal(best[n][keep].view(torch.int32), base[n][keep].view(torch.int32)):
            raise Refused("training changed rows outside the selected region")
    return base | best, {"steps": completed, "batch": batch, "first_loss": first_loss, "last_loss": last_loss,
                         "seconds": budget.elapsed(), "best_step": best_step, "best_validation_loss": best_loss,
                         "last_validation_loss": last_validation_loss, "stop_reason": stop_reason}


# Export.
def _row_spans(changed):
    rows = np.flatnonzero(changed)
    if rows.size == 0:
        return []
    spans, lo, prev = [], rows[0], rows[0]
    for r in rows[1:]:
        if r - prev > 1:
            spans.append((int(lo), int(prev) + 1))
            lo = r
        prev = r
    spans.append((int(lo), int(prev) + 1))
    return spans


def _slot_of(name):
    return int(name.split(".mlp.experts.")[1].split(".")[0]) if ".mlp.experts." in name else None


def _is_router(name):
    return name.endswith(".mlp.gate.weight") or name.endswith(".mlp.gate.e_score_correction_bias")


def export_ops(base, child_tensors, config):
    """Exact changed runs in canonical tensor, slot and row order."""
    ops = []
    for ordinal, (name, shape) in enumerate(layout.tensor_table(config)):
        old, new = base[name], child_tensors[name]
        if old is new:
            continue
        changed = (old.view(torch.int32) != new.view(torch.int32)).reshape(shape[0], -1).any(1).numpy()
        ops.extend(row_ops(config, ordinal, name, new.numpy(), changed))
    return ops


def row_ops(config, ordinal, name, values, changed):
    if _is_router(name):
        prefix = name.split(".mlp.")[0]
        block = config.mtp if prefix == "mtp" else config.layers[int(prefix.split(".")[1])]
        runs = ((int(row), int(row) + 1, block.ff["slots"][row][0]) for row in np.flatnonzero(changed))
    else:
        slot = _slot_of(name)
        runs = ((lo, hi, slot) for lo, hi in _row_spans(changed))
    tail = [(0, d) for d in values.shape[1:]]
    return [{"op": "replace", "region": edit.Region(ordinal, [(lo, hi), *tail], slot),
             "values": values[lo:hi]} for lo, hi, slot in runs]


def payload_kind(structure, base_tensors, child_tensors):
    if structure:
        return "add"
    for name, new in child_tensors.items():
        old = base_tensors[name]
        if bool(((old == 0) & (new != 0)).any()):
            return "add"
    return "refine"


# Growth.
def plan_structure(model, steps):
    """Validate plan structural steps into edit ops (in order)."""
    if not isinstance(steps, list) or not steps:
        raise Refused("grow needs hyper.structure, a nonempty list of steps")
    ops = []
    for step in steps:
        kind = step.get("op")
        allowed = {"widen": {"op", "layer", "to"}, "allocate": {"op", "layer", "slot"},
                   "enable": {"op", "layer", "slot"}, "add_layer": {"op"}, "clear_bypass": {"op", "index"},
                   "grow": {"op", "axis", "layer", "to"}}
        if kind not in allowed:
            raise Refused(f"unsupported structural step {kind}")
        if set(step) - allowed[kind]:
            raise Refused(f"unsupported fields in {kind}: {sorted(set(step) - allowed[kind])}")
        ops.append(dict(step))
    return ops


def initialize_growth(model, ops, std, generator):
    """Function-preserving initial values for new capacity; returns the tensors to train.

    Written tensors are replaced by copies, so a shallow copy of the model stays neutral.
    """
    std = init_scale(std)
    config = model.config
    trainable = set()
    copied = set()

    def own(name):
        if name not in copied:
            model.tensors[name] = model.tensors[name].clone()
            copied.add(name)
        return model.tensors[name]

    for op in ops:
        kind = op["op"]
        if kind == "widen":
            layer = op["layer"]
            prefix = "mtp" if layer == "mtp" else f"layers.{layer}"
            block = config.block(layer)
            nets = ([f"{prefix}.mlp"] if block.ff["type"] == "dense" else
                    [f"{prefix}.mlp.shared_experts"] + [f"{prefix}.mlp.experts.{s}" for s, en in block.ff["slots"]])
            new = op["to"]
            for net in nets:
                for part in ("gate_proj", "up_proj"):
                    t = own(f"{net}.{part}.weight")
                    old = new - op["_added"]
                    t[old:] = torch.randn(t[old:].shape, generator=generator) * std
                    trainable.add(f"{net}.{part}.weight")
                trainable.add(f"{net}.down_proj.weight")  # new columns stay zero: output unchanged
        elif kind == "allocate":
            prefix = "mtp" if op["layer"] == "mtp" else f"layers.{op['layer']}"
            net = f"{prefix}.mlp.experts.{op['slot']}"
            for part in ("gate_proj", "up_proj"):
                t = own(f"{net}.{part}.weight")
                t.copy_(torch.randn(t.shape, generator=generator) * std)
                trainable.add(f"{net}.{part}.weight")
            trainable |= {f"{net}.down_proj.weight", f"{prefix}.mlp.gate.weight"}
        elif kind == "add_layer":
            n = config.N - 1
            prefix = f"layers.{n}"
            for site in ("attn", "ffn"):
                base = own(f"{prefix}.hc_{site}_base")
                for i in range(4):
                    base[8 + 4 * i + i] = 12.0  # mixing close to the identity
                base[4:8] = -12.0  # post close to zero: the new module starts silent
            for name in list(model.tensors):
                if name.startswith(prefix + "."):
                    t = own(name)
                    if name.endswith(GAIN_SUFFIXES):
                        t.fill_(1.0)
                    elif t.dim() > 1 and not name.endswith("_fn"):
                        t.copy_(torch.randn(t.shape, generator=generator) * std)
                    elif name.endswith("_scale"):
                        t.fill_(1.0)
                    trainable.add(name)
    return trainable


# Grow: tensors whose new coordinates start random. Every other new coordinate stays zero:
# the random side only reads channels that are still zero (or gated by a zero gain), so the
# function is unchanged until training writes the zero side.
GROW_RANDOM = {
    0: [("lm_head.weight", 1)],
    1: [(f"self_attn.{n}", 1) for n in ("q_proj.weight", "k_proj.weight", "v_proj.weight", "f_a_proj.weight",
                                         "b_proj.weight", "g_a_proj.weight", "q_a_proj.weight",
                                         "kv_a_proj_with_mqa.weight")] + [("gate_proj.weight", 1), ("up_proj.weight", 1)],
    2: [(f"self_attn.{n}", 0) for n in ("q_proj.weight", "k_proj.weight", "v_proj.weight", "q_conv1d.weight",
                                         "k_conv1d.weight", "v_conv1d.weight")],
    3: [("self_attn.o_proj.weight", 1), ("self_attn.q_conv1d.weight", 0), ("self_attn.k_conv1d.weight", 0),
        ("self_attn.v_conv1d.weight", 0)],
    4: [("self_attn.q_b_proj.weight", 0), ("self_attn.kv_b_proj.weight", 0)],
    5: [("self_attn.kv_b_proj.weight", 0)],  # new key channels; queries stay zero
    6: [("self_attn.kv_b_proj.weight", 0)],  # new value channels; output columns stay zero
    7: [("self_attn.q_b_proj.weight", 1)],
    8: [("self_attn.kv_b_proj.weight", 1)],
}
GROW_ONES = {0: ["norm.weight"], 3: ["self_attn.o_norm.weight"], 7: ["self_attn.q_a_layernorm.weight"],
             8: ["self_attn.kv_a_layernorm.weight"]}


def initialize_grow_step(model, before_config, before_tensors, op, std, generator):
    """Random or unit starts at one Grow step's new coordinates; returns the grown tensors."""
    std = init_scale(std)
    axis = op["axis"]
    layer = op.get("layer")
    prefix = "" if layer is None else ("mtp." if layer == "mtp" else f"layers.{layer}.")
    touched = sorted(n for n, t in model.tensors.items() if before_tensors[n].shape != t.shape)
    # The same map applied to ones marks the coordinates that hold old words.
    probe = layout.Model(before_config.clone(), {n: torch.ones_like(before_tensors[n]) for n in touched})
    applying.grow(probe, axis, layer, op["to"])
    for name in touched:
        old = probe.tensors[name] != 0
        suffix = name[len(prefix):] if prefix else name
        new = model.tensors[name]
        if any(suffix.endswith(n) for n, _ in GROW_RANDOM.get(axis, [])):
            scale = min(std, 1.0 / math.sqrt(max(new.shape[-1], 1)))
            new = torch.where(old, new, torch.randn(new.shape, generator=generator) * scale)
        if any(suffix.endswith(n) for n in GROW_ONES.get(axis, [])):
            new = torch.where(old, new, torch.ones_like(new))
        model.tensors[name] = new
    return set(touched)


def grow(model, ops, std=DEFAULT_INIT_STD, seed=0):
    """Apply structure and new-capacity initialization; returns (neutral, grown model, trainable names).

    `neutral` is the zero-filled structural result (the payload's base for ordinary writes).
    Each Grow step's new coordinates are initialized right after its map; later maps keep them.
    """
    std = init_scale(std)
    try:
        neutral = applying.apply(model, ops)
    except ValueError as error:
        raise Refused(str(error))
    grown = layout.Model(model.config.clone(), dict(model.tensors))
    generator = torch.Generator().manual_seed(seed)
    trainable = set()
    for op in ops:
        if op["op"] == "grow":
            before_config, before_tensors = grown.config.clone(), dict(grown.tensors)
            applying.grow(grown, op["axis"], op.get("layer"), op["to"])
            trainable |= initialize_grow_step(grown, before_config, before_tensors, op, std, generator)
            continue
        if op["op"] == "widen":
            op["_added"] = op["to"] - grown.config.block(op["layer"]).ff["width"]
        applying.STRUCTURE[op["op"]](grown, op)
    trainable |= initialize_growth(grown, [op for op in ops if op["op"] != "grow"], std, generator)
    for op in ops:
        op.pop("_added", None)
    return neutral, grown, trainable


# Weight-space least squares.
def weight_space_memory(config, table):
    """Coefficients of the activation estimate and an upper bound on retained fp32 factors."""
    model_bytes, per_token, per_position = memory_terms(config, table)
    per_rank = 4 * sum(sum(shape) for name, shape in table
                       if len(shape) == 2 and weight_space_target(name))
    return {"model_bytes": model_bytes, "token_bytes": per_token, "position_bytes": per_position,
            "rank_bytes": per_rank}


def weight_space_target(name):
    return not name.startswith("mtp.") and name != "embed_tokens.weight" and not _is_router(name)


def weight_space(model, selection, mixture, hyper, budget, device, log=None):
    """Closed-form ridge updates of selected 2D linear maps, truncated to rank r."""
    rank = int(hyper.get("rank", 8))
    ridge = float(hyper.get("ridge", 1e-2))
    windows = int(hyper.get("windows", 16))
    quant = bool(hyper.get("quant", False))
    targets = [n for n in selection if model.tensors[n].dim() == 2 and weight_space_target(n)]
    if not targets:
        raise Refused("weight-space needs at least one selected 2D projection (not embedding or router)")
    length = mixture.length
    costs = weight_space_memory(model.config, layout.tensor_table(model.config))
    estimate = (costs["model_bytes"] + windows * length * (costs["token_bytes"] + length * costs["position_bytes"])
                + max(0, min(rank, 64)) * costs["rank_bytes"])
    budget.require(estimate, "activation capture")
    params = {k: v.to(device).requires_grad_(False) for k, v in model.tensors.items()}
    captured = {n: [] for n in targets}
    grads = {n: [] for n in targets}
    original = forward.Forward.linear

    def hooked(self, x, name, group=64):
        y = original(self, x, name, group)
        if name in captured:
            captured[name].append(x.detach().reshape(-1, x.shape[-1]))
            y.register_hook(lambda g, name=name: grads[name].append(g.detach().reshape(-1, g.shape[-1])))
        return y

    forward.Forward.linear = hooked
    for n in targets:
        params[n].requires_grad_(True)  # outputs of the targets join the graph
    try:
        batches = fragment_batches(mixture.fixed(windows, "train"), 4)
        for i, (_, batch) in enumerate(batches):
            if budget.expired():
                break
            batch = batch.to(device)
            forward.token_losses(model.config, params, batch, quant).mean().backward()
            for n in targets:
                params[n].grad = None
            if i == 0:
                budget.check_measured()
    finally:
        forward.Forward.linear = original
        for n in targets:
            params[n].requires_grad_(False)
    updates = {}
    for n in targets:
        if not grads[n]:
            continue
        X = torch.cat(captured[n]).cpu().double()
        lo, hi = selection[n] or (0, model.tensors[n].shape[0])
        G = torch.cat(grads[n])[:, lo:hi].cpu().double()
        if float(X.abs().max()) == 0:
            continue
        # min ||X D^T + G||^2 + ridge ||D||^2  ->  D^T = -(X^T X + ridge I)^-1 X^T G
        A = X.t() @ X + ridge * X.shape[0] * torch.eye(X.shape[1], dtype=X.dtype, device=X.device)
        Dt = -torch.linalg.solve(A, X.t() @ G)
        D = Dt.t()
        U, S, Vh = torch.linalg.svd(D, full_matrices=False)
        r = int(min(rank, S.numel(), 64))
        updates[n] = ((lo, hi), (U[:, :r] * S[:r]).float().cpu(), Vh[:r].float().cpu())
        if log:
            log(f"least squares {n}: rank {r}, top singular value {float(S[0]):.3e}")
    if not updates:
        raise NoGain("no selected projection has nonzero input activations (zero model?)")
    return updates


def scaled_ops(model, updates, scale):
    table = {n: i for i, (n, _) in enumerate(layout.tensor_table(model.config))}
    ops = []
    for name, (rows, left, right) in updates.items():
        axes = [rows, (0, model.tensors[name].shape[1])]
        ops.append({"op": "low_rank_add", "region": edit.Region(table[name], axes, _slot_of(name)),
                    "rank": left.shape[1], "left": left.numpy(), "right": right.numpy(), "scale": float(scale)})
    return ops
