"""Size structural plans without allocating their weights."""

import torch

import apply as applying
import layout

GROWTH_CELLS = 549913472
GROWTH_CELLS_PER_TICK = 5124
MAX_PLANNED_WIDTH = 1 << 16


def growth_charge(size, child_size, growth_cells=GROWTH_CELLS, cells_per_tick=GROWTH_CELLS_PER_TICK):
    """The integer charge in ticks for the increase in stored cells."""
    added = child_size - min(size, child_size)
    reference = max(size, growth_cells)
    scaled = (added * growth_cells + reference - 1) // reference
    radicand = ((1 << 90) * growth_cells) // reference
    low, high = 0, (1 << 30) + 1
    while low + 1 < high:
        middle = (low + high) // 2
        if middle ** 3 <= radicand:
            low = middle
        else:
            high = middle
    denominator = (1 << 30) * cells_per_tick
    return (scaled * low + denominator - 1) // denominator


def cells(model):
    return sum(tensor.numel() for tensor in model.tensors.values())


def shape_model(config):
    with torch.device("meta"):
        return layout.Model.zero(config)


def measure(model, structure):
    size = cells(model)
    with torch.device("meta"):
        child_size = cells(applying.apply(model, structure))
    return {"added_cells": max(0, child_size - size), "charge": growth_charge(size, child_size)}


def step_minimum(config, step):
    """First legal target and stride for a valid width or axis increase."""
    if step["op"] == "widen":
        return config.block(step["layer"]).ff["width"] + 16, 16
    axis = step["axis"]
    stride = applying.STRIDES[axis]
    if axis == 0:
        old = config.H
    else:
        block = config.block(step["layer"])
        old = block.h if axis == 1 else block.shape[applying.AXES[axis]]
    return (old // stride + 1) * stride, stride


def minimum_steps(config):
    """The smallest positive move in each supported direction."""
    if not config.tiny:
        step = {"op": "grow", "axis": 0, "layer": None}
        target, _ = step_minimum(config, step)
        if target <= MAX_PLANNED_WIDTH:
            yield [{**step, "to": target}]
    for ref, block in [*enumerate(config.layers), ("mtp", config.mtp)]:
        target = block.ff["width"] + 16
        if target <= MAX_PLANNED_WIDTH:
            yield [{"op": "widen", "layer": ref, "to": target}]
        if block.ff["type"] == "moe":
            # Slots are sorted, so the first gap is an unused identifier.
            slot = next((index for index, (ident, _) in enumerate(block.ff["slots"]) if ident != index),
                        len(block.ff["slots"]))
            yield [{"op": "allocate", "layer": ref, "slot": slot}]
        if config.tiny:
            continue
        for axis in (1, 2, 3) if block.kind == "linear" else (1, 4, 5, 6, 7, 8, 9, 10):
            step = {"op": "grow", "axis": axis, "layer": ref}
            target, _ = step_minimum(config, step)
            if target <= (min(config.H, MAX_PLANNED_WIDTH) if axis == 1 else MAX_PLANNED_WIDTH):
                yield [{**step, "to": target}]


def fit_step(model, step, maximum, target):
    """Find the largest width increase within the target, with a one-stride floor."""
    first, stride = step_minimum(model.config, step)
    structure = [{**step, "to": first}]
    measured = measure(model, structure)
    low, high = 0, (maximum - first) // stride + 1
    while low + 1 < high:
        middle = (low + high) // 2
        candidate = [{**step, "to": first + middle * stride}]
        cost = measure(model, candidate)
        if cost["added_cells"] <= target:
            low, structure, measured = middle, candidate, cost
        else:
            high = middle
    return {"structure": structure, **measured}


def fit(model, structure, scale):
    """Scale the planned increase in stored cells, keeping at least one legal step."""
    if not 0 < scale <= 1:
        raise ValueError("growth scale must be greater than zero and at most one")
    if structure is None:
        structure = [{"op": "add_layer"}]
    original = {"structure": structure, **measure(model, structure)}
    added = original["added_cells"]
    if added == 0:
        return {**original, "minimum_scale": 1.0}

    steps = [{"structure": candidate, **measure(model, candidate)} for candidate in minimum_steps(model.config)]
    smallest = min([original, *steps], key=lambda step: step["added_cells"])
    minimum = smallest["added_cells"]
    minimum_scale = minimum / added
    target = max(minimum, int(added * scale))
    if target >= added:
        return {**original, "minimum_scale": minimum_scale}

    if len(structure) == 1 and structure[0]["op"] in ("grow", "widen"):
        step = structure[0]
        fitted = fit_step(model, step, step["to"], target)
        if fitted["added_cells"] <= target:
            return {**fitted, "minimum_scale": minimum_scale}

    # Prefer feed-forward widening for a substitute step when a stride fits.
    # The trainer can initialize those new coordinates for gradient training.
    widths = (step for step in steps
              if step["structure"][0]["op"] == "widen" and step["added_cells"] <= target)
    fitted = min(widths, key=lambda step: step["added_cells"], default=smallest)
    step = fitted["structure"][0]
    if target > fitted["added_cells"] and step["op"] in ("grow", "widen"):
        maximum = min(model.config.H, MAX_PLANNED_WIDTH) if step.get("axis") == 1 else MAX_PLANNED_WIDTH
        fitted = fit_step(model, step, maximum, target)
    return {**fitted, "minimum_scale": minimum_scale}
