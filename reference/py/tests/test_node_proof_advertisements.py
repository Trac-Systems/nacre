"""Proof advertisement envelopes and historical download admission."""
from dataclasses import replace
from unittest import TestCase

from reference.py.nacre_ref import service
from reference.py.nacre_ref.nbe import MAX_U64, Z, V1, blob, option, u8, u32, u64
from reference.py.nacre_ref.records import transport_id


NET = u32(4) + u32(0)
DOMAIN = service.route(NET, bytes([1]) * 32)
PART = service.PART_BYTES


def find(kind, *, key=Z, index=None):
    if index is None:
        index = 1 if kind == 56 else 0
    return service.Find(17, kind, Z, key, index)


def packets(inv, query):
    header = V1 + inv.net + u8(inv.kind) + inv.id + u64(inv.length)
    selector = V1 + u64(query.request) + u8(query.kind) + query.anchor + query.key + u64(query.index)
    count = (inv.length + PART - 1) // PART
    yield V1 + u8(3) + header
    yield V1 + u8(6) + V1 + header + Z + u64(0) + u64(count)
    yield V1 + u8(8) + selector + option(header)
    size = min(PART, inv.length)
    get = V1 + u64(query.request) + u8(inv.kind) + inv.id + u64(0) + u32(size)
    yield V1 + u8(5) + get + u64(inv.length) + option(blob(bytes(size)))


class ProofAdvertisements(TestCase):
    def assert_admission(self, kind, length, allowed):
        inv = service.Inventory(NET, kind, Z, length)
        findable = kind in (7, 13, 15, 50, 51, 53, 54, 55, 56, 57, 58, 64, 65, 67, 69, 70, 71, 72)
        for tag, wire in zip((3, 6, 8, 5), packets(inv, find(kind)), strict=True):
            with self.subTest(kind=kind, length=length, tag=tag):
                if allowed and (tag != 8 or findable):
                    self.assertEqual(service.control_packet(wire, DOMAIN, transfer=True)[0], tag)
                else:
                    with self.assertRaises(ValueError):
                        service.control_packet(wire, DOMAIN, transfer=True)
        if allowed:
            copy = service.Download(DOMAIN, Z, kind, Z, length, MAX_U64)
            get = copy.get(17, 0)
            data = service.Data(get, length, bytes(get.length))
            copy.accept(get, service.RouteMessage(1, 1, 17, DOMAIN, Z, data))
            self.assertEqual(copy.missing(), PART if length > PART else None)
        else:
            with self.assertRaises(ValueError):
                service.Download(DOMAIN, Z, kind, Z, length, MAX_U64)

    def test_transport_registry_and_proof_floors(self):
        supported = {0, *range(5, 10), *range(13, 60), 64, 65, *range(67, 74)}
        mandatory = {7, 13, *range(53, 60), 64, 65, 67, *range(69, 73)}
        self.assertEqual(set(service._OBJECT_CAPS), supported)
        for kind in range(256):
            if kind not in supported:
                self.assert_admission(kind, 1, False)
            else:
                cap = service._object_cap(kind)
                self.assert_admission(kind, 0, False)
                self.assert_admission(kind, cap, True)
                if cap < MAX_U64:
                    self.assert_admission(kind, cap + 1, False)
            if kind in supported - mandatory:
                self.assertEqual(service.Download(DOMAIN, Z, kind, Z, None, MAX_U64).missing(), 0)
            else:
                with self.assertRaises(ValueError):
                    service.Download(DOMAIN, Z, kind, Z, None, MAX_U64)

        for kind, floor, former_floor in ((71, 61, 55), (72, 377, 239)):
            for length in (former_floor, floor - 1, floor, floor + 1):
                self.assert_admission(kind, length, length >= floor)

    def test_selected_policy_before_download_and_independent_echo_and_digest(self):
        for kind, length, prepared, active in (
            (31, 112780, True, False), (31, 112819, False, True),
            (70, 2647, True, True), (70, 2648, True, True), (70, 2649, False, True),
            (72, 376, False, False), (72, 377, False, True), (72, 378, False, True),
            (72, 678771, False, True), (72, 678772, True, True), (72, 678773, True, True),
        ):
            inv = service.Inventory(NET, kind, Z, length)
            query = find(kind)
            for policy, valid in ((0, prepared), (1, active)):
                with self.subTest(kind=kind, length=length, policy=policy):
                    if valid:
                        service._check_historical_length(inv, policy)
                        if kind != 31:
                            copy = service.sample_download(query, (query, inv), DOMAIN, Z, length, policy=policy)
                            self.assertEqual(copy.get(17, 0).length, length)
                    else:
                        with self.assertRaises(ValueError):
                            service._check_historical_length(inv, policy)
                        if kind != 31:
                            with self.assertRaises(ValueError):
                                service.sample_download(query, (query, inv), DOMAIN, Z, length, policy=policy)

        query = find(72, key=service.SINGLE_ROW, index=2055)
        wire = bytes(377)
        inv = service.Inventory(NET, 72, transport_id(72, wire), len(wire))
        answer = service.ProofReply(query, inv, wire)
        with self.assertRaisesRegex(ValueError, "find selector"):
            service.sample_download(query, (query, inv), DOMAIN, Z, len(wire), policy=0)
        with self.assertRaisesRegex(ValueError, "found echo"):
            service.sample_download(replace(query, index=2054), (query, inv), DOMAIN, Z, len(wire), policy=1)
        with self.assertRaisesRegex(ValueError, "sample digest"):
            service._sample_wire(query, replace(answer, inventory=replace(inv, id=Z)), DOMAIN, len(wire), policy=1)
        self.assertEqual(service._sample_wire(query, answer, DOMAIN, len(wire), policy=1), wire)
