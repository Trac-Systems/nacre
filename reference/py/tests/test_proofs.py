"""Direct 06/12 proof paths anchored to checked headers."""
from dataclasses import replace
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from reference.py.tests.checkpoints import fake_work, funded, network
from reference.py.nacre_ref import node_stream, proofs
from reference.py.nacre_ref.consensus import Body, Header, NET, Pending
from reference.py.nacre_ref.nbe import H, Reader, V1, V2, Z, list_proof, root, seq
from reference.py.nacre_ref.proofs import Settlement, ancestry, snapshot, verify_snapshot
from reference.py.nacre_ref.replay import replay
from reference.py.nacre_ref.transactions import Participant, Tx, action_bytes, witness_bundle
from reference.py.nacre_ref.trials import V6


class SettlementProofs(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(fake_work())
        net = network()
        sender, payer, producer = net.keys.values()
        cls.parent = funded(amount=5000000)
        cls.signed = []
        for i in range(3):
            tx = Tx(NET, Participant(sender.account, nonce=i), ((payer.account, 100),),
                    400000, 11, 2, sponsor=Participant(payer.account, nonce=i))
            cls.signed.append(tx.signed(sender, payer))
        cls.tx = tx
        cls.result = replay(net, cls.parent, Body(transactions=tuple(cls.signed)).encode(), producer=producer)
        cls.child, cls.summary = cls.result.child, cls.result.transactions
        cls.settlement = Settlement(cls.child.header)
        cls.net = net

    def test_inclusion(self):
        paths = self.settlement
        tx, full = paths.build(self.signed[2], self.summary, 2)
        assert paths.verify_tx(tx, self.tx.id, 2) == self.tx
        assert paths.verify_receipt(full, self.tx.id, 2) == self.summary["receipts"][2]
        assert self.summary["witnesses"][2] == H("tx-witness", witness_bundle(self.signed[2]))
        pieces = [V2, V2, self.child.id, self.signed[2], list_proof(self.summary["ids"], 2),
                  list_proof(self.summary["witnesses"], 2), self.summary["receipts"][2],
                  list_proof(self.summary["receipts"], 2)]
        assert full == b"".join(pieces)
        for i in range(len(pieces)):
            corrupt = pieces.copy()
            corrupt[i] = corrupt[i][:-1] + bytes([corrupt[i][-1] ^ 1])
            with self.assertRaises(ValueError):
                paths.verify_receipt(b"".join(corrupt), self.tx.id, 2)
        for i in (0, 1, 4, 5, 7):
            corrupt = pieces.copy()
            corrupt[i] = V1 if i < 2 else corrupt[i][2:]
            with self.assertRaises(ValueError):
                paths.verify_receipt(b"".join(corrupt), self.tx.id, 2)
        for bad in (dict(tx_count=2), dict(tx_root=Z), dict(witness_root=Z), dict(receipt_root=Z)):
            other = Settlement(replace(self.child.header, **bad))
            with self.assertRaises(ValueError):
                other.verify_receipt(full[:4]+other.header.id+full[36:], self.tx.id, 2)
        for tx_id, idx in ((Z, 2), (self.tx.id, 0)):
            with self.assertRaises(ValueError):
                paths.verify_tx(tx, tx_id, idx)

    def test_shared_settlement_proofs(self):
        raw = Path(__file__).with_name("fixtures").joinpath("node-settlement-proofs.nbe").read_bytes()
        r = Reader(raw, 1 << 20)
        r.version()
        assert r.count(3) == 3
        for tag, position in ((0, 2), (55, 0), (57, 0)):
            index = r.uint(8)
            header = Header.decode(r.blob(65536))
            signed = r.blob(196608)
            ids, witnesses = (list(r.items(lambda: r.take(32), 3)) for _ in range(2))
            receipts = list(r.items(lambda: r.blob(113), 3))
            tx, full = r.blob(200776), r.blob(202958)
            assert index == position
            paths = Settlement(header, self.parent.book.settings)
            tx_id = ids[index]
            assert action_bytes(paths.verify_tx(tx, tx_id, index).actions[0])[0] == tag
            assert paths.verify_receipt(full, tx_id, index) == receipts[index]
            assert paths.build(signed, dict(ids=ids, witnesses=witnesses, receipts=receipts), index) == (tx, full)
            witness = 34 + len(signed) - 2
            for bad, tid, idx in ((tx, tx_id, index ^ 1), (tx, Z, index), (tx+b"\0", tx_id, index),
                                  (tx[:witness]+bytes([tx[witness] ^ 1])+tx[witness+1:], tx_id, index)):
                with self.assertRaises(ValueError):
                    paths.verify_tx(bad, tid, idx)
            for bad in (full+b"\0", full[:-1]):
                with self.assertRaises(ValueError):
                    paths.verify_receipt(bad, tx_id, index)
            if tag == 57:
                # Count zero in place of the valid opening event, with a matching root.
                receipt = receipts[0][:-37] + b"\0"
                other = Settlement(replace(header, receipt_root=root([receipt])), paths.settings)
                wire = full[:4] + other.header.id + full[36:2+len(tx)] + receipt + full[-19:]
                with self.assertRaises(ValueError):
                    other.verify_receipt(wire, tx_id, index)
        r.finish()
    def test_reorder(self):
        for txs in (self.signed[::-1], self.signed+self.signed[:1]):
            with self.assertRaises(ValueError):
                replay(self.net, self.parent, Body(transactions=tuple(txs)).encode(), producer=self.net.keys["producer"])

    def test_ancestry(self):
        header = self.child.header.encode()
        wire = V6+self.parent.id+seq([header])
        assert ancestry(wire, self.parent, self.child.id) == [self.child.id]
        for raw in (wire[:-1], wire+b"x", V2+wire[2:], V6+self.parent.id+seq([]),
                    V6+self.parent.id+seq([V1+header[2:]])):
            with self.assertRaises(ValueError):
                ancestry(raw, self.parent, self.child.id)
        with self.assertRaises(ValueError):
            Header.decode(V1+header[2:])

    def test_ancestry_requires_all_context_commitments(self):
        for field in ("rules", "parameters", "pool", "guards"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "ancestry rules"):
                header = replace(self.child.header, **{field: Z}).mine(ids=self.parent.ids)
                ancestry(V6 + self.parent.id + seq([header.encode()]), self.parent, header.id)

    def test_snapshot(self):
        p = self.child
        upgrade = V1+p.rules+seq([])
        idx, refs, parts = snapshot(p, upgrade)
        assert len(refs) == 3 and idx[:2] == V2 and idx[50:181] == p.state
        assert verify_snapshot(idx, parts, p, upgrade) == H("snapshot-index", idx)
        for bad, streams in ((V1+idx[2:], parts), (idx, parts[::-1]), (idx, parts[:-1])):
            with self.assertRaises(ValueError):
                verify_snapshot(bad, streams, p, upgrade)

    def test_empty_header_roots(self):
        prior = self.net.parent
        header = replay(self.net, prior, Body().encode(), producer=self.net.keys["producer"]).child.header
        for key in ("tx_root", "witness_root", "receipt_root", "item_root"):
            mined = replace(header, **{key: Z}).mine()
            with self.assertRaisesRegex(ValueError, "empty"):
                Header.decode(mined.encode())
            with self.assertRaisesRegex(ValueError, "empty"):
                mined.check_work(prior.ids, prior.times, prior.work[-1])
            with self.assertRaisesRegex(ValueError, "empty"):
                ancestry(V6+prior.id+seq([mined.encode()]), prior, mined.id)

    def test_split_history_and_older_pin(self):
        from reference.py.nacre_ref.consensus import Rejection, Transition, checkpoint, choose
        from reference.py.nacre_ref.replay import Activation, BranchIndex, _replay as fixture_replay
        from reference.py.nacre_ref.upgrade import rejection_digest
        from reference.py.tests.checkpoints import advance
        prior = advance(self.parent, 5)
        digest = rejection_digest(prior, Z)
        choice = Rejection(6, prior.id, Z, digest)
        selected = replace(prior, splits=(choice,))
        t = Transition(Z, None, 3, prior.rules, prior.model.id, prior.minimum)
        data = Body(transition=H("transition", t.encode())).encode()
        key = self.net.keys["producer"]
        child = fixture_replay(self.net, selected, data, producer=key, fixture_activation=Activation(t, split=digest))
        index = BranchIndex(selected)
        index.add(child)
        assert index.select() is child.child
        assert choose([selected, child.child], (5, prior.id)) is child.child
        assert checkpoint(child.child, 5)[2:10] == NET
        page = V6 + prior.id + seq([child.child.header.encode()])
        with self.assertRaisesRegex(Pending, "ancestry rules"):
            ancestry(page, selected, child.child.id)
        assert ancestry(page, selected, child.child.id, checked=child.child) == [child.child.id]
        with self.assertRaises(ValueError):
            ancestry(page, prior, child.child.id)
        with self.assertRaisesRegex(ValueError, "wrong-branch"):
            choose([prior, child.child], (5, prior.id))
        with self.assertRaisesRegex(ValueError, "split digest"):
            replace(prior, splits=(replace(choice, digest=digest[:4]+bytes(28)),))
        with self.assertRaisesRegex(ValueError, "split ancestry"):
            replace(prior, splits=(replace(choice, parent=Z),))
        with self.assertRaisesRegex(ValueError, "scheduled rejection"):
            replay(self.net, selected, Body().encode(), producer=key)


class WindowsReads(TestCase):
    """The proof index without os.pread and st_blocks, as Windows runs it."""

    def paths(self, items):
        expected = root(items)
        leaves = (H("merkle-leaf", item) for item in items)
        with TemporaryDirectory() as directory:
            pool = node_stream.Reservations(lambda: node_stream.Resources(2 << 30, 32 << 20, 10), directory)
            with proofs._list_paths(leaves, len(items), expected, pool) as index:
                single = [path for i in range(len(items)) for path in index.paths(i, 1)]
                spans = [list(index.paths(first, len(items) - first)) for first in range(len(items))]
            self.assertEqual(pool._used, [0, 0, 0])
        return single, spans

    def test_index_paths_match_pread_and_the_list_proofs(self):
        for count in (1, 2, 5, 13):
            items = [bytes((i,)) * (i + 1) for i in range(count)]
            unix = self.paths(items)
            self.assertEqual(unix[0], [list_proof(items, i) for i in range(count)])
            seeks = []

            def lseek(fd, offset, whence):
                seeks.append(whence)
                return os.lseek(fd, offset, whence)

            windows_os = SimpleNamespace(lseek=lseek, read=os.read, SEEK_CUR=os.SEEK_CUR, SEEK_SET=os.SEEK_SET)
            windows_sys = SimpleNamespace(platform="win32", maxsize=sys.maxsize)
            with patch.object(proofs, "os", windows_os), patch.object(node_stream, "sys", windows_sys):
                self.assertEqual(self.paths(items), unix)
            self.assertTrue(seeks)
            self.assertEqual(seeks[:3], [os.SEEK_CUR, os.SEEK_SET, os.SEEK_SET])

    def test_windows_allocation_is_the_admitted_length(self):
        status = SimpleNamespace(st_size=4097)
        with patch.object(node_stream, "sys", SimpleNamespace(platform="win32")):
            self.assertEqual(node_stream._allocated(status), 4097)
        self.assertEqual(node_stream._allocated(SimpleNamespace(st_size=1, st_blocks=8)), 4096)
