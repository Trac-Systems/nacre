import json
import os
import subprocess
import sys

import numpy as np
import torch

HERE = os.path.dirname(os.path.abspath(__file__))
TRAINER = os.path.dirname(HERE)
sys.path.insert(0, TRAINER)

import layout  # noqa: E402

PYTHON = sys.executable


def random_tiny(seed=0, scale=1.0):
    """A tiny model with unit-scale random weights (gains near one)."""
    config = layout.Config("tiny")
    g = torch.Generator().manual_seed(seed)
    tensors = {}
    for name, shape in layout.tensor_table(config):
        if name.endswith("norm.weight") or name.endswith("layernorm.weight"):
            t = 1.0 + 0.2 * torch.randn(shape, generator=g)
        elif name.endswith(("_base", "A_log", "dt_bias")):
            t = 0.5 * torch.randn(shape, generator=g)
        elif name.endswith("_scale"):
            t = 0.5 + 0.2 * torch.randn(shape, generator=g)
        elif name.startswith("embed_tokens"):
            t = torch.randn(shape, generator=g)
        elif len(shape) >= 2:
            t = torch.randn(shape, generator=g) / shape[-1] ** 0.5 * scale
        else:
            t = 0.05 * torch.randn(shape, generator=g)
        tensors[name] = t.float()
    return layout.Model(config, tensors)


def markov_tokens(count, seed=3, states=64, branching=3):
    rng = np.random.default_rng(seed)
    vocab = rng.choice(154880, size=states, replace=False).astype(np.uint32)
    nxt = rng.integers(0, states, size=(states, branching))
    state, out = 0, np.empty(count, dtype=np.uint32)
    for i in range(count):
        out[i] = vocab[state]
        state = nxt[state, rng.integers(0, branching)]
    return out


def write_data(directory, count=40000):
    """Training and held-out token files from one Markov source, plus the sources file."""
    os.makedirs(directory, exist_ok=True)
    tokens = markov_tokens(count)
    cut = int(count * 0.9)
    tokens[:cut].astype("<u4").tofile(os.path.join(directory, "train.u32"))
    tokens[cut:].astype("<u4").tofile(os.path.join(directory, "heldout.u32"))
    sources = {"version": 1, "sources": {"markov": {"path": "train.u32", "license": "CC0-1.0"}}}
    with open(os.path.join(directory, "sources.json"), "w") as f:
        json.dump(sources, f)
    return os.path.join(directory, "sources.json"), os.path.join(directory, "heldout.u32")


def write_plan(path, **plan):
    with open(path, "w") as f:
        json.dump(plan, f)
    return path


def run_trainer(*args):
    run = subprocess.run([PYTHON, os.path.join(TRAINER, "trainer.py")] + list(args), capture_output=True, text=True)
    out = json.loads(run.stdout) if run.stdout.strip().startswith("{") else None
    err = None
    for line in reversed(run.stderr.strip().splitlines()):
        if line.startswith("{"):
            err = json.loads(line)
            break
    return run.returncode, out, err, run.stderr
