"""A stand-in for trainer.py with the agreed CLI (inspect, attempt, evaluate).

MOCK_TRAINER names a JSON file: {"attempt_exit": 0, "attempt_sleep": 0,
"evaluate": {...reply...}, "evaluate_exit": 0, "inspect": {...}}. Calls are
appended to MOCK_TRAINER + ".calls".
"""
import json
import os
import sys
import time

config = json.load(open(os.environ["MOCK_TRAINER"]))
command = sys.argv[1]
with open(os.environ["MOCK_TRAINER"] + ".calls", "a") as log:
    log.write(json.dumps(sys.argv[1:]) + "\n")
args = dict(zip(sys.argv[2::2], sys.argv[3::2]))
if command == "inspect":
    print(json.dumps(config.get("inspect", {"profile": "tiny", "regions": [
        {"name": "layers.0.mlp"}, {"name": "layers.1.mlp"}, {"name": "layers.1.attn"}]})))
    sys.exit(0)
if command == "attempt":
    plan = json.load(open(args["--plan"]))
    for name in ("method", "regions", "data", "budget", "hyper", "seed", "rationale", "assist"):
        assert name in plan, name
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
    time.sleep(config.get("evaluate_sleep", 0))
    print(json.dumps(config["evaluate"]))
    sys.exit(config.get("evaluate_exit", 0))
sys.exit(2)
