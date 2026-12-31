"""Offline checks for the point-bound inventory stream."""

import hashlib
import struct
import unittest

from contributor_loop import node

AT = {"network": 1, "fork": 0, "height": "42", "block_id": "01" * 32}


def inventory(count):
    binding = {"at": AT, "rules": "02" * 32, "pool": "03" * 32, "suites": "04" * 32,
               "policy": 0, "tokenizer": "05" * 32, "release": "06" * 32, "manifest": "07" * 32,
               "total": str(count)}
    digest = hashlib.sha256(struct.pack("<H", 1) + bytes.fromhex("02" * 32 + "03" * 32 + "05" * 32)
                            + struct.pack("<Q", count))
    rows = []
    for index in range(count):
        ident = (index + 1).to_bytes(32, "big")
        digest.update(ident + struct.pack("<QB", 100, 26) + b"\x08" * 32
                      + struct.pack("<IBBBB", 3, 2, 0, 6, 1))
        rows.append({"binding": binding, "index": str(index), "kind": 26, "sha256": "08" * 32,
                     "token_count": 3, "base": True, "loss_kinds": [0, 6],
                     "document": {"type": "Document", "id": ident.hex(), "bytes": "100"}})
    binding["digest"] = digest.hexdigest()
    return rows


class Pages(node.Node):
    def __init__(self, rows):
        self.rows = rows
        self.calls = 0

    def call(self, operation, action, at_flag, at, limit_flag, limit, *cursor):
        assert (operation, action, at_flag, limit_flag) == ("exam", "inventory", "--at", "--limit")
        assert self.calls == 0 or cursor == ("--cursor", str(self.calls))
        self.calls += 1
        end = self.calls * limit
        return {"items": self.rows[end - limit:end],
                "next_cursor": str(self.calls) if end < len(self.rows) else None}


class ExamInventoryTest(unittest.TestCase):
    def test_inventory_streams_more_than_64_pages_with_the_same_digest(self):
        rows = inventory(131)
        for limit in (1, 2, 20, 100):
            client = Pages(rows)
            self.assertEqual(list(client.exam_inventory(AT, limit=limit)), rows)
            self.assertEqual(client.calls, (len(rows) + limit - 1) // limit)

    def test_inventory_rejects_truncation_and_mutated_digest(self):
        rows = inventory(4)
        with self.assertRaisesRegex(ValueError, "ended at the wrong count"):
            list(Pages(rows[:3]).exam_inventory(AT, limit=1))
        rows[1]["sha256"] = "09" * 32
        with self.assertRaisesRegex(ValueError, "digest differs"):
            list(Pages(rows).exam_inventory(AT, limit=1))

    def test_inventory_rejects_a_mixed_binding(self):
        rows = inventory(3)
        rows[1]["binding"] = dict(rows[1]["binding"], at=dict(AT, block_id="08" * 32))
        with self.assertRaisesRegex(ValueError, "invalid or out-of-order"):
            list(Pages(rows).exam_inventory(AT, limit=2))
