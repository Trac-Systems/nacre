import re
from unittest import TestCase

from reference.py.nacre_ref import ledger
from reference.py.nacre_ref.crypto import address, network_hrp, parse_address
from reference.py.nacre_ref.nbe import (
    EMPTY, H, H_CONTEXTS, NONE, Reader, SOME, V1, V2, Z, blob, list_proof, nfc, root, seq, string,
    u8, u32, u64, varint, verify_list,
)
from reference.py.nacre_ref.proofs import snapshot_page
from reference.py.nacre_ref.parameters import document


class CodecTests(TestCase):
    def test_hash_registry(self):
        tags = re.findall(r"^\| `([a-z0-9-]+)` \| \d\d \|", document(0).decode(), re.M)
        assert len(tags) == len(H_CONTEXTS) == 93 and set(tags) == H_CONTEXTS
        for bad in ("", "TX", "nacre/v1/tx", "commit-sign", "tick", "micro-header", "block-core", "t1/PublicKey", "tx\0"):
            with self.assertRaises(ValueError):
                H(bad, Z)

    def test_strict_nbe(self):
        for x in (0, 1, 127, 128, 16383, 16384, 2**63 - 1, 2**64 - 1):
            wire = varint(x)
            assert len(wire) == max(1, (x.bit_length() + 6) // 7)
            r = Reader(wire)
            assert r.varint() == x
            r.finish()
        for bad in (b"", b"\x80", b"\x80\x00", b"\x81\x80\x00", b"\xff" * 10,
                    b"\x80" * 9 + b"\x02", b"\x80" * 10 + b"\x01"):
            with self.assertRaises(ValueError):
                Reader(bad).varint()
        for raw in (b"\x02", b"\xff"):
            with self.assertRaises(ValueError):
                Reader(raw).boolean()
            with self.assertRaises(ValueError):
                Reader(raw).option(lambda: 0)
        with self.assertRaises(ValueError):
            Reader(V1).finish()
        with self.assertRaises(ValueError):
            Reader(bytes(2)).version()
        with self.assertRaises(ValueError):
            Reader(varint(2**64 - 1)).items(lambda: None, 100)
        with self.assertRaises(ValueError):
            Reader(b"\x04\xff").blob(10)
        for raw in (b"\x02aa", b"\x02ba"):
            r = Reader(raw)
            with self.assertRaises(ValueError):
                r.items(lambda: r.take(1), 2, ordered_set=True)
        for n in (-1, 256):
            with self.assertRaises(ValueError):
                u8(n)

    def test_unicode_16(self):
        for s in ("é", "abc", "\U000105c9", "\U00016126", "가", "\u0897\u0300"):
            assert nfc(s)
            assert Reader(string(s)).string(32) == s
        for s in ("e\u0301", "\U000105d2\u0307", "\U00016121\U0001611f",
                  "\u0897\u0327", "\u1100\u1161"):
            with self.assertRaises(ValueError):
                Reader(blob(s.encode())).string(32)
        with self.assertRaises(ValueError):
            Reader(blob(b"\xff")).string(1)
        with self.assertRaises(ValueError):
            string("é", 1)

    def test_merkle(self):
        assert root([]) == EMPTY == H("merkle-empty", b"")
        leaves = [u64(i) for i in range(17)]
        a, b, c = [H("merkle-leaf", x) for x in leaves[:3]]
        assert root(leaves[:3]) == H("merkle-node", H("merkle-node", a + b) + c)
        for n in (1, 2, 3, 5, 8, 17):
            expected = root(leaves[:n])
            for i in range(n):
                path = list_proof(leaves[:n], i)
                assert verify_list(path, leaves[i], expected, i, n, 17)
                for bad in (path + b"\0", path[:-1], path[:10] + u64(n + 1) + path[18:]):
                    with self.assertRaises(ValueError):
                        verify_list(bad, leaves[i], expected, i, n, 17)
        with self.assertRaises(ValueError):
            list_proof([], 0)

    def test_ledger(self):
        key = bytes(31) + b"\1"
        a, b = V1 + b"A", V1 + b"B"
        entries = {Z: a, key: b}
        lone = ledger.leaf(Z, H("state-value", a))
        assert ledger.root({}) == Z
        assert ledger.root({Z: a}) == lone
        value = ledger.node(lone, ledger.leaf(key, H("state-value", b)))
        for _ in range(255):
            value = ledger.node(value, Z)
        assert ledger.root(entries) == value
        for tree in ({}, {Z: a}, entries):
            expected = ledger.root(tree)
            for k in (Z, key, b"\x80" + bytes(31), bytes(31) + b"\x04"):
                path = ledger.proof(tree, k)
                assert ledger.verify(path, k, expected) == tree.get(k)
                for bad in (path[:-1], path + b"\x00", path[:2] + bytes([8]) + path[3:]):
                    with self.assertRaises(ValueError):
                        ledger.verify(bad, k, expected)
        # A promoted singleton can be forged into a noncanonical deeper path
        # only if the verifier omits the deepest-sibling rule.
        path = V1 + Z + b"\x01" + blob(a) + seq([Z]) + b"\x01" + Z + H("state-value", a)
        with self.assertRaisesRegex(ValueError, "singleton"):
            ledger.verify(path, Z, ledger.node(lone, Z))
        wrong = V1 + Z + b"\0" + seq([key]) + b"\x01" + b"\x80" + bytes(63)
        with self.assertRaisesRegex(ValueError, "prefix"):
            ledger.verify(wrong, Z, Z)

    def test_balance_proof(self):
        requested, different, block = (1, Z), (1, bytes([128]) + bytes(31)), bytes(range(32))
        key, other = ledger.state_key(*requested), ledger.state_key(*different)
        value = ledger.Account(11).encode()
        tree = {key: value, other: ledger.Account(12).encode()}
        digest = H("state-value", value)
        sibling = ledger.leaf(other, H("state-value", tree[other]))
        # No inner version. The optional value precedes the siblings and the hashed terminal.
        prefix = V1 + key + SOME + blob(value)
        terminal = SOME + key + digest
        split = next(i for i in range(256) if ledger.bit(key, i) != ledger.bit(other, i))
        siblings = seq([Z] * split + [sibling])
        path = prefix + siblings + terminal
        assert ledger.proof(tree, key) == path
        assert ledger.proof({}, key) == V1 + key + NONE + seq([]) + NONE
        assert ledger.proof({key: value}, other) == V1 + other + NONE + seq([]) + terminal
        state = V2 + ledger.root(tree) + bytes(97)
        sid = H("state", state)
        proof = V2 + block + state + path
        assert ledger.verify_balance(proof, block, sid, requested) == value
        for bad in (prefix + terminal + seq([sibling]), prefix + V1 + seq([sibling]) + terminal,
                    prefix + seq([sibling]) + SOME + key + value, path[:-32] + Z,
                    V1 + key + NONE + seq([sibling]) + terminal):
            with self.assertRaises(ValueError):
                ledger.verify(bad, key, ledger.root(tree))
        for bad, bid, expected, query in (
                (proof, Z, sid, requested), (proof, block, sid, different), (proof, block, Z, requested),
                (V1 + proof[2:], block, sid, requested),
                (V2 + block + state[:-1] + SOME + path, block, sid, requested),
                (proof + NONE, block, sid, requested), (proof[2:], block, sid, requested)):
            with self.assertRaises(ValueError):
                ledger.verify_balance(bad, bid, expected, query)
        assert ledger.state_key(26, Z) == H("state-key", u8(26) + Z)
        for space in (0, 13, 14, 19, 25, 27, 63):
            with self.assertRaises(ValueError):
                ledger.state_key(space, Z)

    def test_balance_proof_rejects_noncanonical_accepted_commit(self):
        block, commit = bytes(range(32)), bytes([11]) * 32
        requested = (22, commit)
        key = ledger.state_key(*requested)
        _, _, value = ledger.facts(127, Z, [(commit, Z, 1, None)])[0]
        tree = {key: value}
        state = V2 + ledger.root(tree) + bytes(97)
        proof = V2 + block + state + ledger.proof(tree, key)
        self.assertEqual(ledger.verify_balance(proof, block, H("state", state), requested), value)
        for wrong in (V1 + value[2:], value + NONE, value[:-1], value[:50] + bytes(8) + NONE):
            tree = {key: wrong}
            state = V2 + ledger.root(tree) + bytes(97)
            proof = V2 + block + state + ledger.proof(tree, key)
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                ledger.verify_balance(proof, block, H("state", state), requested)

    def test_snapshot_page(self):
        # Three embedded proofs, including an odd promoted tail with just one sibling.
        refs = [u8(i) + u64(0) + u32(1) + H("snapshot-part", u8(i)) for i in range(3)]
        paths = [list_proof(refs, i) for i in range(3)]
        header = V1 + Z + u64(0)
        entries = [ref + path for ref, path in zip(refs, paths)]
        page = header + seq(entries)
        assert len(paths[-1]) == 51 and paths[-1][:2] == V1
        assert snapshot_page(page, Z, 0, root(refs), 3) == [
            (i, 0, 1, H("snapshot-part", u8(i))) for i in range(3)]
        for bad in (page + NONE, page[:-1], header + seq([]),
                    header + seq([entries[0], refs[1] + paths[1][2:]]),
                    header + seq([entries[0], entries[2]])):
            with self.assertRaises(ValueError):
                snapshot_page(bad, Z, 0, root(refs), 3)
        with self.assertRaises(ValueError):
            snapshot_page(page, Z, 0, root(refs), 4)

    def test_addresses(self):
        words = "qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0s"
        checks = {"nacre": "yd4yda", "tnacre": "eh89rk", "dnacre": "x7rwl7", "pnacre": "qlxey5"}
        for network, hrp in enumerate(checks, 1):
            assert network_hrp(network) == hrp
            assert address(bytes(range(32)), hrp) == hrp + "1" + words + checks[hrp]
            for key in (Z, bytes(range(32)), bytes([255]) * 32):
                s = address(key, hrp)
                assert parse_address(s, hrp) == parse_address(s.upper(), hrp) == key
                assert len(s) == len(hrp) + 59
                for bad in (s[:-1], s[0].upper() + s[1:], s[:-1] + ("p" if s[-1] == "q" else "q")):
                    with self.assertRaises(ValueError):
                        parse_address(bad, hrp)
        assert network_hrp(5) == network_hrp(2**32 - 1) == "pnacre"
        for network in (-1, 0, 2**32, True):
            with self.assertRaises(ValueError):
                network_hrp(network)
        for raw in (bytes(31), bytes(33)):
            with self.assertRaises(ValueError):
                address(raw, "pnacre")
        for wrong in ("nacre", "tnacre", "dnacre", "private"):
            with self.assertRaises(ValueError):
                parse_address(address(Z, "pnacre"), wrong)
        # Valid checksums over noncanonical data, then legacy bech32 and invalid characters.
        for data in (words[:-1] + "3afjvex", "q" + words + "02za0w",
                     words[:-2] + "j5dyud", words[:-1] + "jq0y9mr5",
                     words + "4rk4pk", words + "qlxeyb", words + "qlxeyé"):
            with self.assertRaises(ValueError):
                parse_address("pnacre1" + data, "pnacre")
