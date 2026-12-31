import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import data


class LocalInputs(unittest.TestCase):
    def test_retained_runs_use_verified_attempt_pins_for_older_shards(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / "contributor" / ".teacher-requests"
            directory.mkdir(parents=True, mode=0o700)
            source_map = Path(root) / "sources.json"
            source_map.write_text(json.dumps({"version": 1, "sources": {}}))
            sources = data.Sources(source_map, node=root)
            teacher = {"model": "local", "request_ids": ["one"]}
            job = {"role": "teacher", "job": {"mode": "batch", "public_provenance": True,
                                              "run": "run", "step": 0, "chat": {"model": "local"}}}
            reply = {"model": "local", "request_id": "one"}
            refs = []
            for item, suffix in ((job, ".job"), (reply, ".reply")):
                raw = json.dumps(item).encode()
                pin = hashlib.sha256(raw).hexdigest()
                (directory / (pin + suffix)).write_bytes(raw)
                refs.append(pin)
            meta = {"teacher": [teacher], "attempts": {"one": refs}}
            runs = sources.retained_teacher_runs(json.dumps(meta).encode(), [teacher])
            self.assertEqual(runs[0]["steps"], [{"request_id": "one", "step": 0, "digest": refs[1]}])
            meta["requests"] = {}
            with self.assertRaises(data.Refused):
                sources.retained_teacher_runs(json.dumps(meta).encode(), [teacher])

    def test_local_stream_is_charged_at_its_size_without_a_review_object_cap(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            binary = path / "large.bin"
            index = binary.with_suffix(".idx")
            binary.write_bytes(struct.pack("<100I", *range(100)))
            index.write_bytes(struct.pack("<QQ", 0, 100))
            stream = {"path": str(binary), "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                      "index_sha256": hashlib.sha256(index.read_bytes()).hexdigest()}
            source_map = path / "sources.json"
            source_map.write_text(json.dumps({"version": 1, "sources": {"large": stream | {"license": "MIT"}}}))
            sizes = []
            sources = data.Sources(source_map, strict=True, limits={"ref_bytes": 8}, reserve=sizes.append)
            tokens, offsets, _ = sources.load("large", indexed=True)
            self.assertEqual((len(tokens), list(offsets), sizes), (100, [0, 100], [400, 16]))
