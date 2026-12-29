"""Trace object registry. The type, wire object and upstream inputs stay together."""
from blake3 import blake3
from .nbe import Reader, V1, hash_parts, require, u8


def fixture_hash(name, data):
    """Local trace references and deterministic fixture inputs outside the 00 registry."""
    return blake3(data, derive_key_context="nacre/v1/t1/" + name).digest()


def safety_test_id(wire):
    return blake3(wire, derive_key_context="nacre/v1/safety-test").digest()


def jsonable(value):
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {key: jsonable(x) for key, x in value.items()}
    if isinstance(value, (tuple, list)):
        return [jsonable(x) for x in value]
    return value


DISABLED = frozenset((1, 2, 3, 4, 10, 11, 12, 60, 61, 62, 63, 66))
TRANSPORT = {7: "DelayProof", 13: "SignedTx", 53: "LedgerProof", 54: "BalanceProof",
             55: "ReceiptProof", 56: "Ancestry", 57: "Receipt", 58: "Announcement",
             59: "KemAnnouncement", 64: "DisputeEvidence", 65: "UpgradeReceipt",
             67: "TxProof", 69: "SnapshotPage", 70: "ItemDispute", 71: "PartProof",
             72: "ComparisonProof"}


def enabled(kind, *, policy=None):
    return 0 <= kind <= 73 and kind not in DISABLED and (policy != 2 or kind != 73)


def transport_id(kind, wire):
    """Hash the complete wire bytes in the 11 §6 locator domain."""
    require(kind in TRANSPORT, "unsupported transport type")
    return hash_parts("transport-object", (V1 + u8(kind), wire))


def check_generation(wire):
    from .model import V
    from .scorer import STOPS

    reader = Reader(wire)
    ids = reader.items(lambda: reader.uint(4), 64, 4)
    reason = reader.uint(1)
    reader.finish()
    require(ids and reason in (0, 1) and all(token < V for token in ids),
            "invalid tiny Generation shape")
    require(STOPS.isdisjoint(ids[:-1]) and (reason == 0) == (ids[-1] in STOPS),
            "invalid tiny Generation stop")


class Records:
    def __init__(self):
        self.items = {}

    def put(self, typ, tag, wire, *, prefix=b"", skip=0, **inputs):
        if tag == "t1/" + typ:
            require(not prefix and not skip)
            digest = fixture_hash(typ, wire)
        else:
            digest = hash_parts(tag, (prefix, memoryview(wire)[skip:]))
        record = dict(type=typ, tag=tag, id=digest.hex(), nbe=wire.hex(), inputs=jsonable(inputs))
        if prefix:
            record["prefix"] = prefix.hex()
        if skip:
            record["skip"] = skip
        key = typ, digest
        if key in self.items:
            require(self.items[key]["nbe"] == record["nbe"])
        else:
            self.items[key] = record
        return digest

    def transport(self, kind, typ, wire, **inputs):
        require(enabled(kind) and kind in TRANSPORT and TRANSPORT[kind] == typ, "unsupported transport type")
        return self.put(typ, "transport-object", wire, prefix=V1 + u8(kind), **inputs)

    def embedded(self, typ, wire, **inputs):
        # Local references for fields that have no independent protocol ID.
        if typ == "Generation":
            check_generation(wire)
        return self.put(typ, "t1/" + typ, wire, **inputs)

    def export(self, **metadata):
        return dict(**jsonable(metadata), objects=list(self.items.values()))
