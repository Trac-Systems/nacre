"""Shared Python and Rust regressions for consensus proof handling.

In spec 08 §6.5 step 1, a v6 sibling frames each row as the spec 05 kind
at its position, with that kind's check counts and 1-64 history IDs per side.
The supplied tag cannot change those counts. A history ID outside the
vocabulary is an unrelated row semantic (spec 08 §6.5), so it cannot suppress the
filing of another row. Ordinary bodies keep the full row checks.
"""
from unittest import TestCase

from reference.py.nacre_ref.consensus import Body, V6
from reference.py.nacre_ref.nbe import MAX_U64, Reader, seq, u8, u16, u32, u64
from reference.py.nacre_ref.verification import ItemResult
from reference.py.tests.test_node_framing import STORED, TRANSITION, header, row, rows

FIRST_KIND_16 = 1448
FIRST_GUARD = 1512


def migration_body(group):
    return V6 + b"\x00\x00\x01" + TRANSITION + b"\x00" + seq(group)


class SiblingRowFraming(TestCase):
    def setUp(self):
        self.group = list(rows(STORED, 0, version=V6))

    def decode(self, group, **kwargs):
        raw = migration_body(group)
        return Body.decode(raw, header=header(raw, version=V6, item_count=1544), migration=True, **kwargs)

    def test_tag_cannot_drop_the_checks_of_the_kind_at_its_position(self):
        group = list(self.group)
        # Position 1448 starts kind 16 (two checks per side). Tag it kind 7
        # with no checks: each row is self-consistent, the position is not.
        group[FIRST_KIND_16] = row(0, FIRST_KIND_16, 7, 0, 0, 0, V6)
        for sibling in (False, True):
            if sibling:
                with self.assertRaisesRegex(ValueError, "stored kind"):
                    self.decode(group, sibling=True)
            else:
                # Ordinary bodies check each tag against the draw later.
                self.assertEqual(self.decode(group).items[FIRST_KIND_16].kind, 7)
        self.assertEqual(len(self.decode(self.group, sibling=True).items), 1544)

    def test_unrelated_history_id_is_not_sibling_framing(self):
        group = list(self.group)
        score = u64(0) + seq(())
        tail = seq([u32(0xFFFF_FFFF)]) + seq([u32(0)])
        group[FIRST_GUARD + 1] = (u64(0) + u16(FIRST_GUARD + 1) + u8(17) + u32(1) + score * 2 + tail)
        with self.assertRaisesRegex(ValueError, "guard history"):
            self.decode(group)
        body = self.decode(group, sibling=True)
        item = body.items[FIRST_GUARD + 1]
        self.assertEqual(item.before_ids, (0xFFFF_FFFF,))
        # The row still hashes into the claimed root from its exact bytes.
        self.assertEqual(item.encode(), group[FIRST_GUARD + 1])
        self.assertEqual(body.encode(), migration_body(group))
        # Empty and over-long histories remain framing defects.
        for ids in ((), (0,) * 65):
            bad = list(self.group)
            bad[FIRST_GUARD] = (u64(0) + u16(FIRST_GUARD) + u8(17) + u32(0) + score * 2
                                + seq(map(u32, ids), MAX_U64) + seq([u32(0)]))
            with self.assertRaises(ValueError):
                self.decode(bad, sibling=True)

    def test_disputed_row_keeps_its_id_range(self):
        wire = u64(0) + u16(FIRST_GUARD) + u8(17) + u32(0) + (u64(0) + seq(())) * 2 + seq([u32(0xFFFF_FFFF)]) + seq([u32(0)])
        with self.assertRaisesRegex(ValueError, "guard history"):
            ItemResult.read(Reader(wire))
        framed = ItemResult.read(Reader(wire), sibling=True)
        self.assertEqual((framed.kind, framed.before_ids, framed.after_ids), (17, (0xFFFF_FFFF,), (0,)))
