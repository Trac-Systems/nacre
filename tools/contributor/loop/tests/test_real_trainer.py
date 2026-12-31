"""One CPU training cycle on the private tiny devnet. Run in the loopback sandbox."""

import os
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import patch

LOOP = Path(__file__).resolve().parents[1]
CONTRIBUTOR = LOOP.parent
sys.path.insert(0, str(LOOP))

from contributor_loop import daemon, sources, store
from tests import node_net

REQUIRED = ("NACRE_BIN", "NACRE_TEXT_TOKENIZER_DIR", "NACRE_TEST_SIDECAR_DEPS")


@unittest.skipUnless(all(os.environ.get(key) for key in REQUIRED)
                     and os.environ.get("NACRE_TEST_OUTBOUND_SANDBOX") == "1",
                     "needs the nacre binary, tokenizer, sidecar deps and the loopback sandbox")
class RealTrainerTest(unittest.TestCase):
    def test_cpu_cycle_refuses_too_few_heldout_targets(self):
        sys.path.insert(0, str(CONTRIBUTOR / "trainer" / "tests"))
        sys.path.insert(0, str(CONTRIBUTOR / "data"))
        from common import markov_tokens
        from devnet import OPERATIONS, PRINCIPAL
        from prepare import Shard

        net = node_net.Net(PRINCIPAL, OPERATIONS)
        self.addCleanup(net.close)
        info = net.prepare()
        payout = list(bytes.fromhex(node_net.PAYOUT))
        grant = {"principal": PRINCIPAL, "network": info["network"], "fork": 0, "account": payout,
                 "work": [0x81] * 32, "filing": [0x82] * 32, "requests": 200, "expiry": 1000, "fees": 1000000,
                 "device_millis": 600000, "opening_millis": 1000}
        store.write_json(Path(net.data) / "training" / "policy.json",
                         {"version": 1, "payout": payout, "grants": [grant]})
        net.provision_training_session()
        net.seed()
        net.start(mining=False)

        root = Path(net.root)
        train = root / "prepared" / "train"
        heldout = root / "prepared" / "heldout"
        train.mkdir(parents=True)
        heldout.mkdir()
        tokens = markov_tokens(12000)
        for path, stream in ((train / "markov", tokens[:11000]), (heldout / "heldout", tokens[11000:])):
            shard = Shard(str(path))
            shard.add(stream)
            shard.close()

        env = net.env()
        config = daemon.make_config({
            "nacre": net.nacre, "data": net.data, "work": str(root / "loop"), "train": str(train),
            "heldout": str(heldout / "heldout.bin"),
            "trainer": [sys.executable, "-I", str(CONTRIBUTOR / "trainer" / "trainer.py")],
            "principal": PRINCIPAL, "provision": "builtin", "search": False,
            "signer": {"commit": ["/usr/bin/false"], "opening": ["/usr/bin/false"]},
            "env": env, "trainer_env": dict(env, OMP_NUM_THREADS="2", MKL_NUM_THREADS="2"),
            "methods": ["gradient"],
            "caps": {"seconds": 45, "steps": 16, "memory_gb": 4},
            "min_attempt_seconds": 1, "plan_wait_seconds": 30, "evaluate_reserve_seconds": 40,
            "evaluate_seq_len": 16, "evaluate_windows": 4,
        })
        loop = daemon.Daemon(config)
        self.addCleanup(loop.stop_training, "test ended")
        sources.add_pending(loop.contributor, [
            {"id": "markov", "name": "Synthetic token stream", "license": "cc0-1.0", "origin": "added-by-human"},
        ])
        sources.decide(loop.contributor, "markov", "approved")

        hyper = {"lr": 0.01, "batch": 4, "seq_len": 16, "device": "cpu",
                 "warmup": 0, "validation_windows": 4, "export": "replace"}
        with patch.dict(daemon.plans.DEFAULT_HYPER, {"gradient": hyper}):
            loop.step()
        training = loop.state["training"]
        self.assertIsNotNone(training, loop.paused_reason)
        attempt = Path(training["dir"])
        inspection = store.read_json(attempt / "inspection.json")
        self.assertEqual(inspection.get("profile"), "tiny", (attempt / "inspect.err").read_text())
        self.assertTrue(inspection["zero_model"])
        self.assertEqual(inspection["binding"]["rules"], store.read_json(attempt / "capacity.json")["rules"])

        deadline = time.monotonic() + 180
        while loop.state["training"] is not None and time.monotonic() < deadline:
            loop.step()
            time.sleep(0.1)

        history = loop.history()
        logs = "\n".join(path.read_text()[-1500:] for path in sorted(attempt.glob("*.err")))
        self.assertIsNone(loop.state["training"], logs)
        self.assertIsNone(loop.state["submission"], list(loop.journal.lines()))
        self.assertEqual(len(history), 1, logs)
        self.assertEqual(history[0]["plan_source"], "default", logs)
        self.assertEqual(history[0]["outcome"], "gate-failed", (history[0], logs))
        self.assertFalse(history[0]["submitted"])
        reply = store.read_json(attempt / "evaluate.out")
        self.assertTrue(reply["check_local"]["valid"], reply["check_local"])
        self.assertEqual(reply["gain"]["units"], "2^-32 ticks")
        self.assertNotIn("demand", reply["gain"])
        self.assertGreater(reply["heldout"]["gain_per_token"], 0)
        policy = store.read_json(Path(net.data) / "training" / "policy.json")
        self.assertEqual(bytes(policy["grants"][0]["build_payload"]).hex(), reply["payload"])
        recipe = store.read_json(attempt / "out" / "recipe.json")
        self.assertEqual(recipe["hyper"]["device"], "cpu")
        self.assertEqual(recipe["source_model"]["binding"], inspection["binding"])
        self.assertEqual(history[0]["why"], "held-out set has 64 targets, needs 100000")
        print("Tiny CPU cycle: exact local check valid; held-out set has 64 targets, needs 100000; refused.", flush=True)
