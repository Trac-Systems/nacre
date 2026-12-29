#!/usr/bin/env python3
"""Device smoke run without a node (a few minutes): zero model, synthetic tokens,
one grow attempt (Widen plus embedding, norm and head training) and a held-out
evaluate on the chosen device, plus tiny parity if the scorer example is built.

  smoke.py --device cuda [--profile nacre|tiny] [--steps 20] [--oracle PATH] [--keep DIR]

Prints one JSON line; exit 0 when the attempt gains on held-out windows (and
parity, when run, is within the tolerance of tests/test_parity.py).
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))

import layout  # noqa: E402
from common import random_tiny, write_data  # noqa: E402


def run(args):
    start = time.monotonic()
    proc = subprocess.run([sys.executable, os.path.join(HERE, "trainer.py")] + args, capture_output=True, text=True)
    out = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else None
    return proc.returncode, out, proc.stderr[-3000:], time.monotonic() - start


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--device", default="cuda")
    parser.add_argument("--profile", default="nacre", choices=["nacre", "tiny"])
    parser.add_argument("--steps", type=int, default=20)
    parser.add_argument("--memory-gb", type=float, default=36)
    parser.add_argument("--oracle", help="position_losses example binary for a tiny parity check")
    parser.add_argument("--keep", help="keep the scratch folder here")
    args = parser.parse_args()
    root = args.keep or tempfile.mkdtemp(prefix="trainer-smoke-")
    os.makedirs(root, exist_ok=True)
    report = {"device": args.device, "profile": args.profile}
    try:
        sources, heldout = write_data(root)
        layout.Model.zero(layout.Config(args.profile)).save(os.path.join(root, "model.safetensors"))
        width = layout.Config(args.profile).D + 16
        plan = {"method": "grow", "regions": ["embed_tokens.weight", "norm.weight", "lm_head.weight"],
                "data": [{"source": "markov", "weight": 1}],
                "budget": {"seconds": 240, "steps": args.steps, "memory_gb": args.memory_gb},
                "hyper": {"lr": 0.01, "batch": 4, "seq_len": 256, "device": args.device, "validation_windows": 4,
                          "structure": [{"op": "widen", "layer": 0, "to": width}]}, "seed": 1}
        with open(os.path.join(root, "plan.json"), "w") as f:
            json.dump(plan, f)
        common = ["--node", "/nonexistent", "--model-dir", root, "--profile", args.profile]
        code, out, err, seconds = run(["attempt", *common, "--plan", os.path.join(root, "plan.json"),
                                       "--out", os.path.join(root, "attempt"), "--sources", sources])
        report["attempt"] = {"exit": code, "seconds": round(seconds, 1)}
        if code != 0:
            report["error"] = err
            print(json.dumps(report))
            return 1
        report["attempt"].update({k: out[k] for k in ("loss_before", "loss_after", "bytes", "measured_memory_bytes")})
        code, out, err, seconds = run(["evaluate", *common, "--payload", os.path.join(root, "attempt", "edit-payload.nbe"),
                                       "--heldout", heldout, "--seq-len", "256", "--windows", "8", "--device",
                                       args.device, "--no-exact"])
        report["evaluate"] = {"exit": code, "seconds": round(seconds, 1)}
        if code != 0:
            report["error"] = err
            print(json.dumps(report))
            return 1
        report["evaluate"].update(out["heldout"])
        ok = out["heldout"]["gain_per_token"] > 0
        if args.oracle:
            ok &= parity(args.oracle, args.device, root, report)
        report["ok"] = bool(ok)
        print(json.dumps(report))
        return 0 if ok else 1
    finally:
        if not args.keep:
            shutil.rmtree(root, ignore_errors=True)


def parity(oracle, device, root, report):
    import torch

    import forward

    model = random_tiny(7, scale=0.3)
    directory = os.path.join(root, "parity")
    os.makedirs(directory, exist_ok=True)
    model.save(os.path.join(directory, "in.safetensors"))
    subprocess.run([oracle, "tiny", directory, "--weights", os.path.join(directory, "in.safetensors"), "--seed", "7",
                    "--tokens", "20", "--sequences", "2"], check=True)
    with open(os.path.join(directory, "losses.json")) as f:
        sequences = json.load(f)["sequences"]
    params = {k: v.to(device) for k, v in model.tensors.items()}
    diffs = []
    for seq in sequences:
        with torch.no_grad():
            got = forward.token_losses(model.config, params, torch.tensor([seq["ids"]], device=device), True)
        diffs.append(got[0].cpu().double() - torch.tensor(seq["losses"], dtype=torch.float64) / 2 ** 32)
    d = torch.cat(diffs)
    report["parity"] = {"mean_abs": float(d.abs().mean()), "max_abs": float(d.abs().max())}
    return float(d.abs().mean()) <= 0.002 and float(d.abs().max()) <= 0.01


if __name__ == "__main__":
    sys.exit(main())
