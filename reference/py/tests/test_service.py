from dataclasses import replace
from itertools import permutations
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import market
from reference.py.nacre_ref.consensus import NET
from reference.py.nacre_ref.crypto import TestKey
from reference.py.nacre_ref.ledger import Ledger
from reference.py.nacre_ref.model import EMBED, HEAD, NORM, Model, NACRE, PRODUCTION
from reference.py.nacre_ref.nbe import H, NONE, SOME, V1, V2, Z, Reader, blob, option, seq, u8, u16, u32, u64, u128
from reference.py.nacre_ref.scorer import SCORER2
from reference.py.nacre_ref.staging import DIRECT
from reference.py.nacre_ref.trials import V6
from reference.py.nacre_ref.service import (
    DELAY, EXIT, PART_BYTES, DisputedHistory, Download, Exchange, Inventory, Provider, ServiceSession,
    control_packet, route_message, compatible, evidence_work, frame, handshake, hello, hello_kinds, locate,
    page, release_height, route, service_reserve, topic, usable_announcement,
)
from reference.py.tests.test_edits import UNIT, words_model

V7 = u16(7)


class ServiceVectors(TestCase):
    def test_service_verdict_replays_production_release(self):
        release_id, anchor_id, owner, reporter, stake, tab, peer = (u8(i) * 32 for i in range(1, 8))
        released = Model(PRODUCTION)
        anchor_model = words_model(PRODUCTION, [(EMBED, (0, 0), UNIT), (NORM, (0,), UNIT), (HEAD, (1, 0), UNIT)])
        book = Ledger()
        book.credit(reporter, market.ESCROW + 10_000_000)
        book.credit(owner, 10_000_000)
        market.Stake(owner, 1, market.BOND, DELAY).save(book, stake, initial=True)
        signing = TestKey(u8(8) * 32, u8(9) * 32)
        provider = Provider(peer, b"", signing.public, stake)
        market.Record(provider, 0).save(book, owner, initial=True)
        market.Tab(reporter, owner, 2, 10, b"").save(book, tab, initial=True)
        origin = SimpleNamespace(model=released, height=0, net=NET, id=release_id)
        anchor = SimpleNamespace(model=anchor_model, height=1, net=NET, book=book,
                                 service_score_budget=1_000_000_000_000_000)
        history = (origin, anchor)
        anchor.ancestor = history.__getitem__
        parent = SimpleNamespace(ids=(release_id, anchor_id), ancestor=history.__getitem__)
        release = released.release(NET, release_id, 0)
        price = u128(1) * 2
        quote = V1 + NET + owner + u64(0) + peer + seq([release]) + price + u32(2) + u32(1) + u32(0) + u64(1)
        request = (V1 + NET + tab + u64(1) + owner + u64(0) + anchor_id + release
                   + H("provider-quote", quote) + seq([u32(0)]) + option(None) + u32(1) + price)
        output = seq([u32(0)]) + u8(1)
        receipt = (V1 + NET + owner + u64(0) + anchor_id + release + tab + u64(1)
                   + H("infer-request", request) + H("infer-output", output) + u32(1) * 2 + price + u128(1))
        proof = (receipt + blob(signing.witness(NET, "provider-response", receipt)) + request
                 + quote + blob(signing.witness(NET, "provider-announce", quote)) + output + u32(0))
        reader = Reader(proof)
        dispute = market.ProviderDispute.read(reader)
        reader.finish()
        work, checking, violation, _, _ = dispute.preflight(parent, book, reporter, 2)
        self.assertEqual((work, checking), (9011494936928, 304024068448))
        self.assertFalse(violation())

        for selector in (4, 5, 6):
            with self.subTest(selector=selector):
                formats = V1 + seq(u8(i) + u16(selector if i == 3 else 4) + Z
                                   for i in range(16)) + NONE + NONE
                fmt_id, scorer_id = H("formats", formats), H("scorer", SCORER2)
                roots = {42: fmt_id, 36: scorer_id}
                rules = V1 + Z + b"".join(roots.get(kind, Z) for kind in DIRECT) + NONE
                anchor.rules = H("rules", rules)
                book.active_data = {(41, anchor.rules): rules, (42, fmt_id): formats,
                                    (36, scorer_id): SCORER2}
                with patch.object(market, "make_scorer", wraps=market.make_scorer) as make_scorer:
                    self.assertFalse(violation())
                make_scorer.assert_called_once_with(released, SCORER2, scorer_selector=selector)

    def test_epoch_and_keys(self):
        owner, peer, first, second = [TestKey(u8(i)*32, u8(i+1)*32).public for i in (1, 3, 5, 7)]
        account = (owner[1:-32], owner[-32:])
        kem = u8(9) + bytes(31 + 1152) + u8(17)*32
        a = Provider(peer[-32:], kem, first, u8(170)*32)
        b = replace(a, signing=second)
        c = replace(b, stake=u8(187)*32)
        wire = a.enroll(100, [], account)
        assert wire.hex().startswith("33ca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c09")
        assert len(wire) == 3268 and wire[1249:1252].hex() == "c10f00"
        assert b.enroll(101, [a], account)[0] == c.enroll(102, [a, b], account)[0] == 52
        for bad in (c, replace(c, signing=first), replace(c, signing=second[:-32]+first[-32:]),
                    replace(c, peer=Z), replace(c, peer=owner[-32:]), replace(c, kem=Z+kem[32:]),
                    replace(c, kem=bytes([255])*32+kem[32:]),
                    replace(c, kem=kem[:32]+bytes.fromhex("010d00")+kem[35:])):
            with self.assertRaises(ValueError):
                bad.enroll(103, [a, b, c], account)
        with self.assertRaises(ValueError):
            a.enroll(EXIT, [], account)

    def test_headroom(self):
        assert release_height(102, 20) == 122
        assert release_height(110, 20) == 130
        assert release_height(EXIT, DELAY) == EXIT + 52560
        assert max(EXIT+15+17, EXIT+15+4032) < 2**64
        assert release_height(100, 1) == 116
        for n in (0, 52561, 2**64-101):
            with self.assertRaises(ValueError):
                release_height(100, n)

    def test_protected_filing(self):
        from functools import partial
        m = Model(NACRE)
        regular = 2 * 2510962465758464 + 2**30
        assert service_reserve(m) == regular
        cap = regular + 303924070122498
        profile = (0, 1, Z, Z)
        check = partial(compatible, regular_reserve=regular)
        assert check(100, 104, profile, profile, m, cap)
        assert not check(100, 104, profile, profile, m, cap-1)
        assert not check(100, 104, profile, (1, *profile[1:]), m, cap)
        assert not check(100, 116, profile, profile, m, cap)
        assert evidence_work(m, 100, 104, 116, [1], 1, [2], 0) == 164240263440126
        for h, ids in ((117, [1]), (116, []), (116, [154880]), (116, [1]*32768)):
            with self.assertRaises(ValueError):
                evidence_work(m, 100, 104, h, [1], 1, ids, 0)

    def test_hello(self):
        assert hello_kinds(bytes.fromhex("023a3b")) == [58, 59]
        for kinds in ("033a3b3c", "013d", "013e", "013f", "014a", "023b3a", "023a3a"):
            with self.assertRaises(ValueError):
                hello_kinds(bytes.fromhex(kinds))

        from reference.py.nacre_ref.consensus import NET
        from reference.py.nacre_ref.records import DISABLED, Records
        assert DISABLED == {1, 2, 3, 4, 10, 11, 12, 60, 61, 62, 63, 66}
        assert route(NET, Z) == NET+Z and topic(NET, Z) == H("swarm-topic", NET+Z)
        offered = seq(map(u8, (0, 5, 6, 7, 8, 9, 13, 55, 56, 57, 67, 70, 73)))
        assert hello(V7+NET+Z+NONE+offered, NET, Z)[-1] == 73
        for bad in (V1+NET+Z+NONE+offered, V2+NET+Z+NONE+offered, V6+NET+Z+NONE+offered,
                    V7+NET+Z+NONE+NONE+offered, V7+NET+Z+SOME+Z+offered):
            with self.assertRaises(ValueError):
                hello(bad, NET, Z)
        for k in DISABLED:
            with self.assertRaises(ValueError):
                hello_kinds(seq([u8(k)]))
            with self.assertRaises(ValueError):
                Records().transport(k, "Reserved", V1)

    def test_prepared_exam_bridge_inventory_and_draw_lengths(self):
        def inventory(kind, length):
            return control_packet(V1 + u8(3) + V1 + NET + u8(kind) + Z + u64(length), NET + Z)[1]

        assert inventory(73, 100) == Inventory(NET, 73, Z, 100)
        for kind, length in ((73, 99), (73, 101), (31, 112800), (31, 112915), (31, 200144)):
            with self.assertRaises(ValueError):
                inventory(kind, length)
        for length in (112780, 112819, 112914, 112916, 200143):
            assert inventory(31, length).length == length

    def test_page_and_startup(self):
        points = [u64(i)+u8(i)*32 for i in range(5)]
        prefix = V2+u64(9)
        request = prefix+seq(points[2::-1])+u16(2)
        query = locate(request)
        reply = prefix+SOME+points[2]+seq(points[3:])+SOME
        common, entries, more = page(reply, query)
        assert common == (2, u8(2)*32) and [h for h, _ in entries] == [3, 4] and more
        assert page(prefix+NONE*3, query) == (None, [], False)
        for bad in (V1+request[2:], prefix+seq(points)+u16(1), request[:-2]+u16(0), request+b"x"):
            with self.assertRaises(ValueError):
                locate(bad)
        for bad in (V1+reply[2:], prefix+NONE*2+SOME, prefix+SOME+points[1]+seq(points[3:])+NONE):
            with self.assertRaises(ValueError):
                page(bad, query)
        handshake(frame(V2+Z), Z)
        handshake(frame(V2+SOME))
        for raw, expected in ((frame(V1+Z), Z), (frame(V1+SOME), None), (frame(V2+NONE), None),
                              (frame(V2+Z), u8(1)*32), (frame(V2+Z)[:-1], Z)):
            with self.assertRaises(ValueError):
                handshake(raw, expected)
        assert len(frame(bytes(8388604))) == 8388608
        with self.assertRaises(ValueError):
            frame(bytes(8388605))

    def test_checked_tip(self):
        assert usable_announcement(42, 42, [b"a", b"a"])
        assert not usable_announcement(42, 41, [b"a"])
        assert not usable_announcement(42, 42, [b"a", b"b"])
        assert not usable_announcement(None, 42, [b"a"])


ROOT = Path(__file__).resolve().parents[3]
PEER, BACKUP = bytes([7])*32, bytes([8])*32


def ipc(direction, tag, number, fields):
    return frame(V1 + u8(direction) + u8(tag) + u64(number) + fields)


def get_wire(get):
    return V1 + u64(get.request) + u8(get.kind) + get.id + u64(get.offset) + u32(get.length)


def inv_wire(inv):
    return V1 + inv.net + u8(inv.kind) + inv.id + u64(inv.length)


class HistoryTransport(TestCase):
    def setUp(self):
        self.domain = route(u32(4) + u32(0), Z)
        self.kinds = (5, 6, 70)
        self.now = 1

    def session(self):
        return ServiceSession({self.domain: (None, self.kinds)})

    def test_prepared_proof_locators(self):
        self.kinds = (70, 71, 72, 73)
        session = self.session()
        self.greet(session, PEER)
        for kind, index, length in ((70, 24704, 438), (71, 1, 1079), (72, 0, 620000)):
            with self.subTest(kind=kind):
                find = V1 + u64(kind) + u8(kind) + Z + Z + u64(index)
                inv = Inventory(self.domain[:8], kind, Z, length)
                session.send(ipc(0, 9, kind, self.domain + PEER + V1 + u8(7) + find), self.now)
                found = V1 + u8(8) + find + option(inv_wire(inv))
                assert session.receive(ipc(1, 6, 0, self.domain + PEER + found), self.now).value[1][1] == inv

    def test_rule_set_inventory_lengths(self):
        for length in (291, 323):
            inv = Inventory(self.domain[:8], 41, Z, length)
            assert control_packet(V1 + u8(3) + inv_wire(inv), self.domain) == (3, inv)
        for length in (1, 292, 322, 324):
            inv = Inventory(self.domain[:8], 41, Z, length)
            with self.assertRaisesRegex(ValueError, "inventory"):
                control_packet(V1 + u8(3) + inv_wire(inv), self.domain)

    def test_inventory_and_data_share_object_lengths(self):
        from reference.py.nacre_ref.service import Get

        for kind, length, valid in (
            (5, 591, True), (5, 3997, True), (5, 592, False),
            (9, 262144, True), (9, 262145, False),
            (22, 16483, True), (22, 16484, False),
            (32, 11911, True), (32, 11910, False), (32, 11912, False),
            (71, 61, True), (71, 60, False), (72, 377, True), (72, 376, False),
        ):
            inv = inv_wire(Inventory(self.domain[:8], kind, Z, length))
            get = get_wire(Get(1, kind, Z, 0, length))
            for tag, payload in ((3, inv), (6, V1 + inv + Z + u64(0) + u64(1)),
                                 (5, get + u64(length) + option(blob(bytes(length))))):
                with self.subTest(kind=kind, length=length, tag=tag):
                    raw = V1 + u8(tag) + payload
                    if valid:
                        control_packet(raw, self.domain, transfer=True)
                    else:
                        with self.assertRaises(ValueError):
                            control_packet(raw, self.domain, transfer=True)

    def test_transport_locators_require_known_download_length(self):
        from reference.py.nacre_ref.service import Get

        for kind, length in ((7, 100), (13, 300), (70, 438), (71, PART_BYTES), (72, PART_BYTES)):
            with self.subTest(kind=kind):
                with self.assertRaisesRegex(ValueError, "download length"):
                    Download(self.domain, PEER, kind, Z, None, PART_BYTES)
                copy = Download(self.domain, PEER, kind, Z, length, PART_BYTES)
                raw = V1 + u8(4) + get_wire(copy.get(1, 0))
                assert control_packet(raw, self.domain, transfer=True) == (4, copy.get(1, 0))
                if length < PART_BYTES:
                    raw = V1 + u8(4) + get_wire(Get(1, kind, Z, 0, PART_BYTES))
                    with self.assertRaisesRegex(ValueError, "get range"):
                        control_packet(raw, self.domain, transfer=True)

    def greet(self, session, peer):
        hello = V1 + u8(0) + V7 + self.domain + NONE + seq(map(u8, self.kinds))
        msg = session.receive(ipc(1, 6, 0, self.domain + peer + hello), self.now)
        assert msg.value == (0, self.kinds)
        remote = Exchange(self.kinds)
        remote.packet(control_packet(hello, self.domain), inbound=True, now=self.now)
        return remote

    def fetch(self, session, peer, get):
        return session.send(ipc(0, 3, get.request, self.domain + get_wire(get) + seq([peer])), self.now)

    def transfer(self, session, remote, copy, get, source):
        domain, peer = self.domain, copy.peer
        self.fetch(session, peer, get)
        query = get_wire(get)
        remote.packet(control_packet(V1 + u8(4) + query, domain, transfer=True), inbound=True, now=self.now)
        length = len(source) if source is not None else 0
        part = None if source is None else blob(source[get.offset:get.offset+PART_BYTES])
        reply = query + u64(length) + option(part)
        remote.packet(control_packet(V1 + u8(5) + reply, domain, transfer=True), inbound=False, now=self.now)
        received = session.receive(ipc(1, 1, get.request, domain + peer + reply), self.now)
        copy.accept(get, received)

    def test_existing_route_frames_match(self):
        fixtures = json.loads((ROOT / "sidecar/test/fixtures/ipc-frames.json").read_text())
        tags = {"fetch": (0, 3), "serve": (0, 4), "fetch-result": (1, 1), "serve-request": (1, 2),
                "send-hello": (0, 9), "send-locate": (0, 9), "receive-page": (1, 6),
                "send-inv": (0, 9), "send-feed": (0, 9), "send-find": (0, 9),
                "receive-found": (1, 6), "peer-up": (1, 3), "peer-down-relay": (1, 3),
                "ack-queued": (1, 7), "ack-refused": (1, 7), "ack-unavailable": (1, 7)}
        for fixture in fixtures:
            if fixture["name"] not in tags:
                continue
            direction, tag = tags[fixture["name"]]
            raw = bytes.fromhex(fixture["frame"])
            decoded = route_message(raw, direction, self.session().domains)
            assert decoded.tag == tag
            with self.assertRaises(ValueError):
                route_message(raw, 1-direction, self.session().domains)
            with self.assertRaises(ValueError):
                route_message(raw[:-1], direction, self.session().domains)

    def test_recover_rejected_sibling_in_every_arrival_order(self):
        from reference.py.nacre_ref.consensus import Body, Header, Pending
        from reference.py.nacre_ref.nbe import read_list_proof
        from reference.py.nacre_ref.trace import stage
        from reference.py.nacre_ref.verification import MAX_ITEMS, decode_dispute
        from reference.py.tests.checkpoints import fake_work, network

        net = network()
        with fake_work():
            _, trace = stage(net, net.parent, 18)
        case = trace["blocks"][-1]["negative"][5]
        assert case["verdict"] == "invalid block"
        records = {row["id"]: row for row in trace["objects"]}
        header = records[case["block"]]
        body = records[header["inputs"]["body_id"]]
        evidence = records[case["proof"]]
        data = {k: bytes.fromhex(row["nbe"]) for k, row in zip(self.kinds, (header, body, evidence))}
        ids = {5: bytes.fromhex(header["id"]), 6: bytes.fromhex(body["id"]),
               70: H("transport-object", V1 + u8(70) + data[70])}
        self.domain = data[5][2:42]
        inv = Inventory(self.domain[:8], 70, ids[70], len(data[70]))
        find = V1 + u64(1) + u8(70) + ids[5] + Z + u64(case["index"])

        def check(header_bytes, body_bytes, proof):
            header = Header.decode(header_bytes)
            body = Body.decode(body_bytes)
            assert header.body_id == body.id and header.id == ids[5]
            target, item, path = decode_dispute(proof)
            assert target == header.id
            assert body.items[case["index"]] == item
            r = Reader(path)
            read_list_proof(r, bytes.fromhex(evidence["inputs"]["result"]), header.item_root,
                            case["index"], header.item_count, MAX_ITEMS)
            r.finish()
            return header.id

        for order in permutations(self.kinds):
            session = self.session()
            remote = self.greet(session, PEER)
            session.send(ipc(0, 9, 10, self.domain + PEER + V1 + u8(7) + find), self.now)
            session.receive(ipc(1, 7, 10, u8(0)), self.now)
            found = V1 + u8(8) + find + option(inv_wire(inv))
            assert session.receive(ipc(1, 6, 0, self.domain + PEER + found), self.now).value[1][1] == inv
            history = DisputedHistory(self.domain, ids[5])
            history.expect_body(ids[6])
            query = control_packet(V1 + u8(7) + find, self.domain)[1]
            history.expect_evidence(inv, query=query)
            wrong = Download(self.domain, PEER, 6, ids[6], None, PART_BYTES)
            self.transfer(session, remote, wrong, wrong.get(11, 0), data[6][:-1] + bytes([data[6][-1] ^ 1]))
            with self.assertRaisesRegex(ValueError, "history digest"):
                history.stage(wrong)

            for i, kind in enumerate(order):
                with self.assertRaises(Pending):
                    history.resolve(check)
                peer = PEER if i == 0 else BACKUP
                if i == 1:
                    session.receive(ipc(1, 3, 0, PEER + NONE + NONE), self.now)
                    remote = self.greet(session, BACKUP)
                copy = Download(self.domain, peer, kind, ids[kind], len(data[kind]), PART_BYTES)
                self.transfer(session, remote, copy, copy.get(12+i, 0), data[kind])
                assert history.stage(copy)
                if kind == 5:
                    assert Header.decode(history.header()).id == ids[5]

            def missing_ancestry(*_):
                raise Pending("missing work ancestry")

            with self.assertRaisesRegex(Pending, "missing work ancestry"):
                history.resolve(missing_ancestry)
            assert history.resolve(check) == ids[5]
            for index in (case["index"] + 1, Header.decode(data[5]).item_count):
                history.expect_evidence(inv, query=replace(query, index=index))
                with self.assertRaisesRegex(ValueError, "dispute index"):
                    history.resolve(check)

    def test_reconnect_cancels_handles_and_resumes_out_of_order_parts(self):
        from reference.py.nacre_ref.service import Get
        session = self.session()
        remote = self.greet(session, PEER)
        raw = V2 + bytes(PART_BYTES + 15)
        copy = Download(self.domain, PEER, 6, Z, len(raw), len(raw))
        self.transfer(session, remote, copy, copy.get(1, PART_BYTES), raw)
        get = copy.get(2, 0)
        self.fetch(session, PEER, get)
        serve_get = Get(21, 6, Z, 0, PART_BYTES)
        serve = get_wire(serve_get)
        session.receive(ipc(1, 2, 97, self.domain + PEER + serve), self.now)
        with self.assertRaises(ValueError):
            session.send(ipc(0, 4, 97, self.domain + PEER + get_wire(get) + u64(0) + NONE), self.now)

        session.receive(ipc(1, 3, 0, PEER + NONE + NONE), self.now)
        remote = self.greet(session, PEER)
        with self.assertRaises(ValueError):
            session.receive(ipc(1, 1, 2, self.domain + PEER + get_wire(get) + u64(0) + NONE), self.now)
        with self.assertRaises(ValueError):
            session.send(ipc(0, 4, 97, self.domain + PEER + serve + u64(0) + NONE), self.now)
        self.transfer(session, remote, copy, copy.get(3, 0), None)
        assert copy.missing() == 0
        self.transfer(session, remote, copy, copy.get(4, 0), raw)
        assert copy.finish() == raw

    def test_next_missing_visits_each_contiguous_part_once(self):
        from reference.py.nacre_ref.service import Data, RouteMessage

        class CountedParts(dict):
            reads = 0

            def __getitem__(self, offset):
                self.reads += 1
                return super().__getitem__(offset)

        count = 8
        total = count * PART_BYTES
        copy = Download(self.domain, PEER, 6, Z, total, total)
        copy.parts = CountedParts()
        part = bytes(PART_BYTES)
        for index in range(count):
            offset = index * PART_BYTES
            assert copy.missing() == offset
            get = copy.get(index + 1, offset)
            copy.accept(get, RouteMessage(1, 1, get.request, self.domain, PEER, Data(get, total, part)))
        assert copy.missing() is None
        assert copy.missing() is None
        assert copy.parts.reads == count

    def test_removing_a_counted_part_reopens_the_gap(self):
        from reference.py.nacre_ref.service import Data, RouteMessage

        total = 2 * PART_BYTES + 3
        parts = [bytes([1]) * PART_BYTES, bytes([2]) * PART_BYTES, bytes([3]) * 3]

        def received():
            copy = Download(self.domain, PEER, 6, Z, total, total)
            for index, content in enumerate(parts):
                get = copy.get(index + 1, index * PART_BYTES)
                copy.accept(get, RouteMessage(1, 1, get.request, self.domain, PEER, Data(get, total, content)))
            return copy

        copy = received()
        assert copy.missing() is None
        del copy.parts[PART_BYTES]
        fresh = Download(self.domain, PEER, 6, Z, total, total)
        fresh.parts.update({0: parts[0], 2 * PART_BYTES: parts[2]})
        for candidate in (copy, fresh):
            assert candidate.missing() == PART_BYTES
            assert candidate.finish() is None
            candidate.parts[PART_BYTES] = parts[1]
            assert candidate.missing() is None
            assert candidate.finish() == b"".join(parts)
        other = received()
        other.missing()
        other.parts.pop(0)
        assert other.missing() == 0
        other.parts.clear()
        assert other.missing() == 0

    def test_wrong_peer_disabled_kinds_timeouts_and_oversize(self):
        from reference.py.nacre_ref.records import DISABLED
        session = self.session()
        self.greet(session, PEER)
        self.greet(session, BACKUP)
        get = Download(self.domain, PEER, 6, Z, None, PART_BYTES).get(1, 0)
        self.fetch(session, PEER, get)
        data = get_wire(get) + u64(0) + NONE
        with self.assertRaisesRegex(ValueError, "fetch echo"):
            session.receive(ipc(1, 1, 1, self.domain + BACKUP + data), self.now)
        with self.assertRaisesRegex(ValueError, "stale reply"):
            session.receive(ipc(1, 1, 1, self.domain + PEER + data), self.now + 20)
        for k in sorted(DISABLED | {74}):
            with self.assertRaises(ValueError):
                control_packet(V1 + u8(4) + get_wire(replace(get, kind=k)), self.domain, transfer=True)
            with self.assertRaises(ValueError):
                control_packet(V1 + u8(3) + inv_wire(Inventory(self.domain[:8], k, Z, 1)), self.domain)
            with self.assertRaises(ValueError):
                control_packet(V1 + u8(8) + V1 + u64(0) + u8(k) + Z*2 + u64(0) + NONE, self.domain)
        too_big = get_wire(get) + u64(PART_BYTES+1) + option(blob(bytes(PART_BYTES+1)))
        with self.assertRaises(ValueError):
            route_message(ipc(1, 1, 1, self.domain + PEER + too_big), 1, session.domains)
        with self.assertRaises(ValueError):
            route_message(ipc(0, 9, 2, self.domain + PEER + V1 + u8(4) + get_wire(get)), 0, session.domains)

    def test_refused_control_response_can_be_retried(self):
        session = self.session()
        self.greet(session, PEER)
        scope = self.domain + PEER
        query = V1 + u64(10) + u8(70) + Z*2 + u64(0)
        session.receive(ipc(1, 6, 0, scope + V1 + u8(7) + query), self.now)
        found = scope + V1 + u8(8) + query + NONE
        session.send(ipc(0, 9, 1, found), self.now)
        with self.assertRaisesRegex(ValueError, "response already queued"):
            session.send(ipc(0, 9, 2, found), self.now)
        session.receive(ipc(1, 7, 1, u8(1)), self.now)
        session.send(ipc(0, 9, 2, found), self.now)
        session.receive(ipc(1, 7, 2, u8(0)), self.now)
        with self.assertRaisesRegex(ValueError, "stale reply"):
            session.send(ipc(0, 9, 3, found), self.now)
