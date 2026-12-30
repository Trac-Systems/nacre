"""Token sources for training and held-out evaluation.

A token file is a flat little-endian u32 stream of token IDs (below V), for
example documents encoded with the pinned tokenizer and joined by end-of-text
154820. A sources file maps source IDs to token files and their provenance:

    {"version": 1, "sources": {"ID": {"path": "...", "license": "SPDX", "locator": "optional"}}}

Relative paths resolve against the sources file. Each file's content hash is
the recipe input hash of its exact bytes (spec 04 recipe data reference).
"""
import json
import os

import numpy as np
import torch

import edit

VOCABULARY = 154880


class Refused(Exception):
    """A plan or input the trainer will not guess about (exit code 2)."""


def read_tokens(path):
    raw = open(path, "rb").read()
    if len(raw) % 4:
        raise Refused(f"{path}: token file length is not a multiple of 4")
    tokens = np.frombuffer(raw, dtype="<u4")
    if tokens.size and int(tokens.max()) >= VOCABULARY:
        raise Refused(f"{path}: token ID outside the vocabulary")
    return tokens, raw


class Sources:
    def __init__(self, path):
        if not path or not os.path.exists(path):
            raise Refused("no sources file (--sources or NACRE_TRAINER_SOURCES)")
        value = json.load(open(path))
        if value.get("version") != 1 or not isinstance(value.get("sources"), dict):
            raise Refused("sources file version or shape")
        self.base = os.path.dirname(os.path.abspath(path))
        self.entries = value["sources"]

    def load(self, source):
        entry = self.entries.get(source)
        if entry is None:
            raise Refused(f"unknown data source {source}")
        for key in entry:
            if key not in ("path", "license", "locator", "note"):
                raise Refused(f"unsupported source field {key}")
        if not entry.get("license"):
            raise Refused(f"source {source} has no license")
        path = entry["path"] if os.path.isabs(entry["path"]) else os.path.join(self.base, entry["path"])
        tokens, raw = read_tokens(path)
        ref = {"source": source, "content_hash": edit.recipe_input_hash(raw).hex(), "license": entry["license"],
               "tokens": int(tokens.size)}
        if entry.get("locator"):
            ref["locator"] = entry["locator"]
        return tokens, ref


class Mixture:
    """Weighted windows from several token streams; split into train and validation by position."""

    def __init__(self, streams, weights, length, seed, validation=0.05):
        self.length = length
        self.rng = np.random.default_rng(seed)
        self.train, self.valid = [], []
        window = length + 1
        for tokens in streams:
            if tokens.size < 2 * window:
                raise Refused("a data source is shorter than two windows")
            cut = max(window, min(int(tokens.size * (1 - validation)), tokens.size - window))
            self.train.append(tokens[:cut])
            self.valid.append(tokens[cut:])
        self.seen = np.unique(np.concatenate(self.train))  # token IDs present in training windows
        w = np.asarray(weights, dtype=np.float64)
        if (w <= 0).any():
            raise Refused("data weights must be positive")
        self.weights = w / w.sum()

    def batch(self, size, split="train"):
        pool = self.train if split == "train" else self.valid
        rows = []
        for _ in range(size):
            s = pool[self.rng.choice(len(pool), p=self.weights)]
            at = self.rng.integers(0, s.size - self.length - 1 + 1)
            rows.append(s[at:at + self.length + 1].astype(np.int64))
        return torch.from_numpy(np.stack(rows))

    def fixed(self, count, split="valid", seed=12345):
        rng = np.random.default_rng(seed)
        pool = self.train if split == "train" else self.valid
        rows = []
        for i in range(count):
            s = pool[i % len(pool)]
            at = rng.integers(0, s.size - self.length - 1 + 1)
            rows.append(s[at:at + self.length + 1].astype(np.int64))
        return torch.from_numpy(np.stack(rows))


def heldout_windows(path, length, count, seed=7):
    """Deterministic windows of a held-out token file (disjoint from training by construction of the file)."""
    tokens, raw = read_tokens(path)
    if tokens.size < length + 1:
        length = tokens.size - 1
    if length < 1:
        raise Refused("held-out file has fewer than two tokens")
    rng = np.random.default_rng(seed)
    starts = sorted(set(int(x) for x in rng.integers(0, tokens.size - length, size=count)))
    rows = [tokens[a:a + length + 1].astype(np.int64) for a in starts]
    return torch.from_numpy(np.stack(rows)), edit.recipe_input_hash(raw).hex()
