"""Fit checked gradient and growth deltas on fixed validation targets."""

from dataclasses import dataclass
import hashlib
from itertools import islice
import math
import platform

import numpy as np
import torch

import apply as applying
import edit
import layout
import methods
import sizing

VERSION = 1
def decomposition_pin():
    config = getattr(np.__config__, "CONFIG", {}).get("Build Dependencies", {}).get("lapack")
    if config is None:
        config = np.__config__.get_info("lapack_opt_info")
    return {"implementation": "numpy-lapack-gesdd/rn64-ordered-v1", "numpy": np.__version__,
            "platform": [platform.system(), platform.release(), platform.machine()],
            "lapack": {key: config.get(key) for key in ("name", "version", "openblas configuration")}}


def ordered_dot(a, b):
    return float(np.add.accumulate(a * b)[-1])


def thin_factors(delta):
    """Canonical right vectors and ordered D V multiplication in binary64."""
    _, singular, right = np.linalg.svd(delta, full_matrices=False)
    positive = int(np.count_nonzero(singular > 0))
    right = right[:positive]
    begin = 0
    while begin < positive:
        end = begin + 1
        while end < positive and singular[end] == singular[begin]:
            end += 1
        if end - begin > 1:
            block = right[begin:end].copy()
            basis = []
            n = block.shape[1]
            for column in range(n):
                vector = np.zeros(n, dtype=np.float64)
                for row in block:
                    vector += row[column] * row
                for earlier in basis:
                    vector -= ordered_dot(vector, earlier) * earlier
                norm = math.sqrt(ordered_dot(vector, vector))
                # A numerical zero is measured against the binary64 roundoff of projection.
                if norm <= n * np.finfo(np.float64).eps:
                    continue
                basis.append(vector / norm)
                if len(basis) == len(block):
                    break
            if len(basis) != len(block):
                raise ValueError("the equal-singular subspace could not be reproduced")
            right[begin:end] = basis
        begin = end
    for vector in right:
        if np.signbit(vector[np.argmax(np.abs(vector))]):
            vector *= -1
    return right


def shorter_factors(op, old, ceilings, budget, resident):
    new = op["values"]
    rows, cols = new.shape
    exact_bytes = edit.measure_op(op)

    def factor_bytes(rank):
        m, n = rows * rank, cols * rank
        return (1 + len(op["region"].encode()) + 4 + len(edit.varint(m)) + 4 * m
                + len(edit.varint(n)) + 4 * n + 4)

    if factor_bytes(1) >= exact_bytes:
        return {}
    # Thin U, S and V, input and LAPACK copies/workspace, ordered products and retained factors.
    thin = min(rows, cols)
    maximum = min(thin, ceilings[0])
    workspace = 8 * (3 * rows * cols + 4 * (rows + cols) * thin + 10 * thin**2 + 16 * thin)
    workspace += 32 * (rows + cols) * maximum
    if resident + workspace > budget.memory:
        return {}
    budget.check()
    try:
        delta = np.subtract(new, old, dtype=np.float64)
        right = thin_factors(delta)[:maximum]
        if not len(right):
            return {}
        left = np.zeros((rows, len(right)), dtype=np.float64)
        for column in range(cols):
            budget.check()
            left += delta[:, column:column + 1] * right[:, column]
        left, right = left.astype("<f4"), right.astype("<f4")
        if not np.isfinite(left).all() or not np.isfinite(right).all():
            return {}
    except (ValueError, np.linalg.LinAlgError):
        return {}
    budget.check()
    variants = {}
    for ceiling in ceilings:
        rank = min(ceiling, len(right))
        if factor_bytes(rank) < exact_bytes:
            # Right-sized copies: a prefix view would keep the full factor buffers alive.
            variants[ceiling] = {"op": "low_rank_add", "region": op["region"], "rank": rank,
                                 "left": np.ascontiguousarray(left[:, :rank]).copy(),
                                 "right": np.ascontiguousarray(right[:rank]).copy(), "scale": 1.0}
    return variants


def bit_chunks(tensor):
    return tensor.detach().numpy().reshape(-1).view("<u4")


def same_bits(a, b):
    return a is b or np.array_equal(bit_chunks(a), bit_chunks(b))


def state_digest(model, names, check):
    digest = hashlib.sha256()
    for name in sorted(names):
        check()
        digest.update(edit.text(name))
        digest.update(memoryview(bit_chunks(model.tensors[name])).cast("B"))
    return digest.hexdigest()


def changed_rows(base, trained, check):
    changes = {}
    for name, shape in base.table():
        old, new = base.tensors[name], trained[name]
        if old is new:
            continue
        check()
        old_bits, new_bits = bit_chunks(old).reshape(shape[0], -1), bit_chunks(new).reshape(shape[0], -1)
        changed = np.zeros(shape[0], dtype=bool)
        step = max(1, sizing.CHUNK // old_bits.shape[1])
        for lo in range(0, shape[0], step):
            check()
            span = slice(lo, lo + step)
            changed[span] = (old_bits[span] != new_bits[span]).any(1)
        if changed.any():
            changes[name] = changed
    return changes


def all_zero(model, check):
    for tensor in model.tensors.values():
        check()
        if bool(tensor.count_nonzero()):
            return False
    return True


def priorities(base, trained, changes, frequency, cold, check):
    mandatory, optional = {}, []
    for name, changed in changes.items():
        indices = np.flatnonzero(changed)
        order = np.arange(len(indices))
        if name == "norm.weight" and cold:
            mandatory[name] = indices
            continue
        old, new = (tensors[name].numpy().reshape(len(changed), -1) for tensors in (base.tensors, trained))
        scores = np.zeros(len(indices), dtype=np.float64)
        step = max(1, sizing.CHUNK // old.shape[1])
        for lo in range(0, len(indices), step):
            check()
            span = slice(lo, lo + step)
            delta = np.subtract(new[indices[span]], old[indices[span]], dtype=np.float64)
            np.square(delta, out=delta)
            scores[span] = np.add.accumulate(delta, axis=1)[:, -1]
        if name in sizing.VOCABULARY:
            scores *= 1 + frequency[indices]
            if cold:
                best = int(scores.argmax())
                mandatory[name] = indices[best:best + 1]
                order = order[order != best]
        optional.extend((float(scores[i]), name, int(indices[i])) for i in order)
    # Stable sorting preserves ordinal and row (also the stable slot order for routers).
    optional.sort(key=lambda entry: -entry[0])
    return mandatory, optional


def selected_runs(base, trained, changes, mandatory, optional, retained):
    if retained != len(optional):
        masks = {name: np.zeros_like(changed) for name, changed in changes.items()}
        for name, rows in mandatory.items():
            masks[name][rows] = True
        for _, name, row in islice(optional, retained):
            masks[name][row] = True
    else:
        masks = changes
    return [(name, op) for ordinal, (name, _) in enumerate(base.table()) if name in masks
            for op in methods.row_ops(base.config, ordinal, name, trained[name].numpy(), masks[name])]


def ordinary_result(base, ops, check):
    child = applying.apply(base, ops, check=check)
    names = set()
    adds = False
    table = base.table()
    for op in ops:
        check()
        region = op["region"]
        name = table[region.tensor_id][0]
        span = applying.region_slices(region)
        old, new = base.tensors[name][span], child.tensors[name][span]
        if (not bool(torch.isfinite(new).all()) or float(new.abs().max()) > 16):
            raise ValueError("ordinary replay leaves the scorer weight domain")
        if not same_bits(old, new):
            if not torch.equal(old, new):  # Zero sign alone has no effect on a path.
                names.add(name)
            adds |= bool(((old == 0) & (new != 0)).any())
    return child, names, adds


@dataclass
class Fit:
    kind: str
    ops: list
    recipe: dict
    plan: dict
    before: float
    after: float
    targets: int
    score: tuple
    charges: dict
    declaration: bytes
    state: str
    names: set
    retained: int
    factor_bytes: int


def halved(value):
    while value:
        yield value
        value //= 2


def validation_total(model, windows, device, budget):
    losses = methods.indexed_loss_sums(model.config, model.tensors, windows, device, chunk=1, budget=budget)
    budget.check()
    if losses is None or any(not math.isfinite(loss) for loss in losses):
        raise ValueError("invalid fitting validation loss")
    return math.fsum(losses)


def fit(parent, base, trained, structure, plan, validation, frequency, pricing, budget, device, recipe,
        *, resident, output_dir, capacity=None, shortest=False, application=None):
    """Compare every distinct feasible list at a retained count before selecting."""
    check = budget.check
    changes = changed_rows(base, trained, check)
    if not changes:
        raise methods.NoGain("training changed no stored value")
    cold = all_zero(parent, check)
    required = set(layout.REGIONS) if cold else set()
    if required - changes.keys():
        raise methods.NoGain("the zero parent needs changed embedding, final gains and output paths")
    mandatory, optional = priorities(base, trained, changes, frequency, cold, check)
    hyper = plan.get("hyper", {})
    ceilings = list(halved(min(hyper.get("rank", 8), pricing.live["rank"])))
    preference = hyper.get("export", "replace")
    score_parent = parent if application is None else application[0]
    score_base = base if application is None else application[1]
    targets = sum(len(row) - 1 for window in validation for row in window)
    if not targets:
        raise ValueError("no validation targets")
    length = max(len(fragment) for window in validation for fragment in window)
    workspace = methods.validation_workspace(score_base.config, length, device)
    budget.require(resident + workspace, "validation workspace")
    before = validation_total(score_parent, validation, device, budget)

    best = None
    last_limit = None
    smallest_excess = None
    non_size_limit = False
    feasible = False
    resource_error = None
    for retained in [*halved(len(optional)), 0]:
        check()
        runs = selected_runs(base, trained, changes, mandatory, optional, retained)
        if not runs:
            continue
        exact = [op for _, op in runs]
        held = best.factor_bytes if best is not None else 0
        alternatives = None
        retained_bytes = 0
        seen = set()
        for ceiling in [0, *ceilings]:
            check()
            if ceiling and alternatives is None:
                alternatives = []
                for name, op in runs:
                    options = {}
                    if op["values"].ndim == 2 and not methods._is_router(name):
                        span = applying.region_slices(op["region"])
                        old = base.tensors[name].numpy()[span]
                        options = shorter_factors(op, old, ceilings, budget, resident + held + retained_bytes)
                        if options:
                            factors = next(iter(options.values()))
                            retained_bytes += 4 * factors["rank"] * sum(old.shape)
                    alternatives.append(options)
            ordinary = [alternatives[i].get(ceiling, op) for i, op in enumerate(exact)] if ceiling else exact
            signature = tuple(op.get("rank", 0) for op in ordinary)
            if signature in seen:
                continue
            seen.add(signature)
            mode = "low_rank" if any(signature) else "replace"
            effective = hyper | {"export": mode}
            effective.pop("rank", None)
            if mode == "low_rank":
                effective["rank"] = ceiling
            fit_info = {"version": VERSION, "selection": edit.selection_digest(ordinary)}
            fitted_plan = plan | {"hyper": effective, "fit": fit_info}
            embedded = recipe(fitted_plan)
            ops = structure + ordinary
            names = {name for name, _ in runs}
            reserve = sum(score_base.tensors[name].numel() * 4 for name in names)
            try:
                # Reserve the current and selected encodings, validation and one replay scratch.
                replay = resident + reserve + held + retained_bytes + 32 * sizing.CHUNK
                budget.require(replay, "edit replay workspace")
                # A size refusal must be known before allocating the candidate model.
                charges, declaration, _ = pricing.measure("add" if structure else "refine", ops, embedded)
                peak = replay + max(workspace, 2 * charges["payload_bytes"])
                budget.require(peak, "edit replay and publication")
                storage = sizing.storage_available(output_dir, capacity)
                if charges["payload_bytes"] + charges["protected_bytes"] > storage:
                    raise methods.OutOfBudget("insufficient local storage for the edit and protected opening")
                child, changed, adds = ordinary_result(score_base, ordinary, check)
            except edit.SizeLimit as error:
                if smallest_excess is None or error.length < smallest_excess.length:
                    smallest_excess = error
                last_limit = str(error)
                continue
            except methods.OutOfBudget as error:
                check()  # A deadline aborts the complete comparison.
                resource_error = error
                continue
            except ValueError as error:
                check()
                non_size_limit = True
                last_limit = str(error)
                continue
            if not changed or required - changed:
                continue
            kind = "add" if structure or adds else "refine"
            charges["memory_peak"] = peak
            charges["storage_peak"] = charges["payload_bytes"] + charges["protected_bytes"]
            feasible = True
            after = validation_total(child, validation, device, budget)
            gain = (before - after) * 2**32 + targets * (charges["size_credit"] - charges["growth_charge"])
            if not after < before or gain <= 0:
                del child
                continue
            score = (-gain, charges.get("burn", 0), charges["payload_bytes"], charges["products"], mode != preference)
            if shortest:
                score = (charges["payload_bytes"], *score)
            if best is None or score < best.score:
                best = Fit(kind, ops, embedded, fitted_plan, before / targets, after / targets, targets, score,
                           charges, declaration,
                           state_digest(child, names, check), names, retained, retained_bytes if ceiling else 0)
                held = 0
            del child
        check()
        if best is not None and not shortest:
            break
    if best is None:
        if feasible:
            raise methods.NoGain("no feasible encoding kept strict validation gain after the full growth charge")
        if resource_error is not None:
            raise resource_error
        if smallest_excess is not None and not non_size_limit:
            raise smallest_excess
        if last_limit:
            raise sizing.Capacity(last_limit)
        raise methods.NoGain("no encoding preserved an effective ordinary write and all required paths")
    return best
