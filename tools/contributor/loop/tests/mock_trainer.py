"""A stand-in for trainer.py with the agreed CLI.

MOCK_TRAINER names a JSON file: {"attempt_exit": 0, "attempt_sleep": 0,
"evaluate": {...reply...}, "evaluate_exit": 0, "inspect": {...}, "growth_fit": {...},
"growth_fit_by_scale": {"1.0": {...}}}. Calls are appended to MOCK_TRAINER + ".calls".
"""
import json
import os
import sys
import time

config = json.load(open(os.environ["MOCK_TRAINER"]))
command = sys.argv[1]
with open(os.environ["MOCK_TRAINER"] + ".calls", "a") as log:
    log.write(json.dumps(sys.argv[1:]) + "\n")
flags = [arg for arg in sys.argv[2:] if arg == "--approve-build"]
options = [arg for arg in sys.argv[2:] if arg != "--approve-build"]
args = dict(zip(options[::2], options[1::2]))
assert "--nacre" in args
if command == "inspect":
    default = {"profile": "tiny", "parameters": 100, "near_zero": False, "zero_model": False, "regions": [
        {"name": "layers.0.mlp"}, {"name": "layers.1.mlp"}, {"name": "layers.1.attn"},
        {"name": "embed_tokens.weight"}, {"name": "norm.weight"}, {"name": "lm_head.weight"}],
        "weight_space_memory": {"model_bytes": 10000, "token_bytes": 10, "position_bytes": 1, "rank_bytes": 100}}
    capacity = json.load(open(args["--limits"]))
    assert capacity["rules"] == args["--rules"]
    binding = {key: capacity[key] for key in ("point", "rules", "release", "limits")}
    binding.update(index="11" * 32, manifest=capacity["release"][100:], capacity=capacity)
    print(json.dumps({"ok": True, "binding": binding, "source": {"head": capacity["point"], "binding": binding}}
                     | config.get("inspect", default)))
    sys.exit(0)
if command == "fit-growth":
    assert os.path.isfile(args["--inspection"])
    scale = args["--scale"]
    assert 0 < float(scale) <= 1
    result = config.get("growth_fit_by_scale", {}).get(scale, config.get("growth_fit"))
    print(json.dumps(result or {"reason": "the model layout is unavailable"}))
    sys.exit(0)
if command == "attempt":
    assert json.load(open(args["--inspection"]))["binding"]["capacity"]["phase"] == "next"
    plan = json.load(open(args["--plan"]))
    for name in ("method", "regions", "data", "budget", "hyper", "seed", "rationale", "assist"):
        assert name in plan, name
    with open(args["--sources"]) as handle:
        sources = json.load(handle)
    assert sources["version"] == 1
    assert set(sources["sources"]) == {item["source"] for item in plan["data"]}
    assert all(os.path.isfile(entry["path"]) for entry in sources["sources"].values())
    time.sleep(config.get("attempt_sleep", 0))
    code = config.get("attempt_exit", 0)
    if code == 0:
        os.makedirs(args["--out"], exist_ok=True)
        open(os.path.join(args["--out"], "edit-payload.nbe"), "wb").write(b"payload-" + str(plan["seed"]).encode())
        json.dump({"method": plan["method"], "assist": plan["assist"]}, open(os.path.join(args["--out"], "recipe.json"), "w"))
        json.dump({"loss": 1.0}, open(os.path.join(args["--out"], "local-eval.json"), "w"))
    else:
        print(json.dumps({"error": "exit %d" % code}), file=sys.stderr)
    sys.exit(code)
if command == "evaluate":
    assert ("--approve-build" in flags) == config.get("expect_approve_build", True)
    # A pinned evaluation budget: the operator's memory cap and the reserved time.
    budget = json.load(open(args["--budget"]))
    assert set(budget) == {"seconds", "memory_gb"} and budget["seconds"] > 0 and budget["memory_gb"] > 0, budget
    time.sleep(config.get("evaluate_sleep", 0))
    print(json.dumps(config["evaluate"]))
    sys.exit(config.get("evaluate_exit", 0))
sys.exit(2)
