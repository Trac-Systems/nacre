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
    print(json.dumps(config.get("inspect", {"profile": "tiny", "parameters": 100, "regions": [
        {"name": "layers.0.mlp"}, {"name": "layers.1.mlp"}, {"name": "layers.1.attn"}]})))
    sys.exit(0)
if command == "fit-growth":
    assert os.path.isfile(args["--inspection"])
    scale = args["--scale"]
    assert 0 < float(scale) <= 1
    result = config.get("growth_fit_by_scale", {}).get(scale, config.get("growth_fit"))
    print(json.dumps(result or {"reason": "the model layout is unavailable"}))
    sys.exit(0)
if command == "attempt":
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
    time.sleep(config.get("evaluate_sleep", 0))
    print(json.dumps(config["evaluate"]))
    sys.exit(config.get("evaluate_exit", 0))
sys.exit(2)
