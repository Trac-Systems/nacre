"""Audit an isolated node trace from wire inputs.

Use UTF-8 JSON Lines. The first object has version (1), genesis and start
(checked block IDs). Each subsequent object has header, body, id, state
(the full State wire), and comparisons in execution order. Each comparison
records draw, before_scores and after_scores IDs. All wire values and IDs
are lowercase hex. Optional block fields are payloads ([id, wire] entries),
staged ([kind, id, wire] entries), siblings (raw header/body and optional
payloads/staged), settlement ([index, TxProof, ReceiptProof] entries), and
ancestry ([start height, Ancestry] for a page ending at this block).

The caller supplies trust independently of the trace. The CLI starts from
prepared tiny genesis. An optional --profile file supplies isolated test
approvals as an array of objects with families ([id, generator, class, enabled]
entries), report and spec (raw UTF-8 text). The API can also start from a
caller-supplied trusted checkpoint, with only the suffix audited here.
An optional SHA-256 covers the complete trace file.
"""
import argparse
from binascii import unhexlify
from hashlib import file_digest
import json
from pathlib import Path
import re

from blake3 import blake3

if __package__:
    from .nacre_ref import proofs, replay
    from .nacre_ref.consensus import Pending
    from .nacre_ref.exam import Policy1Draw, read_checked_row
    from .nacre_ref.nbe import H, Reader, root, u16, varint
    from .nacre_ref.network import Network
    from .nacre_ref.outcome import BASE_ROWS, Family, Registry
else:
    from nacre_ref import proofs, replay
    from nacre_ref.consensus import Pending
    from nacre_ref.exam import Policy1Draw, read_checked_row
    from nacre_ref.nbe import H, Reader, root, u16, varint
    from nacre_ref.network import Network
    from nacre_ref.outcome import BASE_ROWS, Family, Registry


class FirstDifference(ValueError):
    """The first divergent record, in trace order, with its checked location."""

    def __init__(self, height, field, reason, *, comparison=None, position=None, offset=None):
        self.height, self.field = height, field
        self.comparison, self.position, self.offset = comparison, position, offset
        location = f"height {height} {field}" if height is not None else field
        if comparison is not None:
            location += f" comparison {comparison}"
        if position is not None:
            location += f" position {position}"
        if offset is not None:
            location += f" byte {offset}"
        super().__init__(f"{location}: {reason}")


def _mapping(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _fields(record, required, optional=()):
    if not isinstance(record, dict):
        raise ValueError("record type")
    required = set(required)
    if not required <= record.keys() <= required.union(optional):
        raise ValueError("record fields")


def _wire(encoded, size=None):
    if not isinstance(encoded, str):
        raise ValueError("hex wire type")
    if re.fullmatch(r"[0-9a-f]*", encoded) is None:
        raise ValueError("noncanonical hex wire")
    raw = unhexlify(encoded)
    if size is not None and len(raw) != size:
        raise ValueError("noncanonical hex wire or length")
    return raw


def _compare(actual, claimed, height, field, **location):
    if actual != claimed:
        offset = next((i for i, (a, b) in enumerate(zip(actual, claimed)) if a != b),
                      min(len(actual), len(claimed)))
        raise FirstDifference(height, field, "wire differs", offset=offset, **location)


def _claimed(record, actual, height, field, **location):
    try:
        claimed = _wire(record[field])
    except ValueError as error:
        raise FirstDifference(height, field, str(error), **location) from error
    _compare(actual, claimed, height, field, **location)


def _objects(entries, *, typed=False):
    result = {}
    for entry in entries:
        if typed:
            kind, digest, wire = entry
            if type(kind) is not int or not 0 <= kind <= 255:
                raise ValueError("staged object kind")
            key = kind, _wire(digest, 32)
        else:
            digest, wire = entry
            key = _wire(digest, 32)
        if key in result:
            raise ValueError("duplicate detached input")
        result[key] = _wire(wire)
    return result


def _inputs(record):
    return (_wire(record["header"]), _wire(record["body"]), _objects(record.get("payloads", ())),
            _objects(record.get("staged", ()), typed=True))


def _scores(version, draw, model, count):
    digest = blake3(derive_key_context="nacre/v1/exam-scores")
    digest.update(u16(version) + draw + model + varint(count))
    return digest


def _row(cursor, width):
    comparison, position, kind, ordinal = (cursor.uint(n) for n in (8, width, 1, 4))
    scores = []
    histories = []
    for _ in range(2):
        start = cursor.pos
        read_checked_row(cursor, kind)
        scores.append(cursor.data[start:cursor.pos])
    if kind >= 17:
        for _ in range(2):
            start = cursor.pos
            count = cursor.varint()
            cursor.skip(4 * count)
            histories.append(cursor.data[start:cursor.pos])
    else:
        histories = (b"", b"")
    return (comparison, position, kind, ordinal), (scores[0], histories[0]), (scores[1], histories[1])


def _coordinates(draw):
    for (kind, _, _), ordinal in zip(draw.jobs, draw.ordinals, strict=True):
        yield kind, ordinal
    if isinstance(draw, Policy1Draw):
        for band in draw.schedule.bands:
            for ordinal in range(band.quota):
                yield 25, ordinal


def _commitments(body, result, claimed):
    """Reproject actual row bytes, without using the replay table's commitment IDs."""
    table, header = result.table, result.child.header
    height = header.height
    if not isinstance(claimed, list) or len(claimed) != len(table.pairs):
        raise FirstDifference(height, "comparisons", "count differs")
    if not table.pairs:
        _compare(root(()), header.item_root, height, "item_root")
        return

    wide = isinstance(table.pairs[0].draw, Policy1Draw)
    width = 8 if wide else 2
    raw = memoryview(body)
    rows = Reader(raw, len(raw))
    if wide:
        # The checked body framer vouches for the row-list start. Its digest and
        # comparison offsets play no part in this pass.
        rows.pos = table.source.data.start
    else:
        rows.pos = len(raw) - len(varint(header.item_count)) - sum(len(item.encode()) for item in table.items)
    if rows.varint() != header.item_count:
        raise FirstDifference(height, "item_count", "count differs")

    def leaves():
        previous_start = None
        for pair, record in zip(table.pairs, claimed, strict=True):
            number, start = pair.number, rows.pos
            try:
                _fields(record, ("draw", "before_scores", "after_scores"))
            except ValueError as error:
                raise FirstDifference(height, "comparison record", str(error), comparison=number) from error
            draw = H("exam-items", pair.draw.wire)
            _claimed(record, draw, height, "draw", comparison=number)
            count = pair.draw.schedule.rows if wide else BASE_ROWS
            left = _scores(2 if wide else 1, draw, pair.before.id, count)
            right = _scores(2 if wide else 1, draw, pair.after.id, count)
            prefix = u16(3 if wide else 2) + draw + pair.before.id + pair.after.id
            if previous_start is not None:
                previous = Reader(raw, len(raw))
                previous.pos, previous.end = previous_start, start
            for pos, (kind, ordinal) in zip(range(count), _coordinates(pair.draw), strict=True):
                offset = rows.pos
                location = dict(comparison=number, position=pos)
                coords, baseline, child = _row(rows, width)
                if coords != (number, pos, kind, ordinal):
                    raise FirstDifference(height, "item coordinates", "row differs", offset=offset, **location)
                if previous_start is not None:
                    _, _, prior = _row(previous, width)
                    _compare(prior[0], baseline[0], height, "shared score", **location)
                    _compare(prior[1], baseline[1], height, "shared history", **location)
                left.update(baseline[0])
                right.update(child[0])
                digest = blake3(derive_key_context="nacre/v1/exam-result")
                digest.update(prefix)
                digest.update(raw[offset:rows.pos])
                yield digest.digest()
            _claimed(record, left.digest(), height, "before_scores", comparison=number)
            _claimed(record, right.digest(), height, "after_scores", comparison=number)
            if previous_start is not None:
                previous.finish()
            previous_start = start

    _compare(root(leaves()), header.item_root, height, "item_root")
    rows.finish()


def _proofs(record, result):
    child = result.child
    verified = result.transactions
    seen = set()
    for index, tx, receipt in record.get("settlement", ()):
        if type(index) is not int or not 0 <= index < child.header.tx_count or index in seen:
            raise FirstDifference(child.height, "settlement", "invalid or duplicate index")
        seen.add(index)
        anchored = proofs.Settlement.at(child)
        tx_id = verified["ids"][index]
        try:
            anchored.verify_tx(_wire(tx), tx_id, index)
            actual = anchored.verify_receipt(_wire(receipt), tx_id, index)
        except ValueError as error:
            raise FirstDifference(child.height, "settlement", str(error), position=index) from error
        _compare(verified["receipts"][index], actual, child.height, "receipt", position=index)
    if "ancestry" in record:
        height, wire = record["ancestry"]
        if type(height) is not int or not 1 <= child.height - height <= min(child.height, proofs.ANCESTRY_HEADERS):
            raise FirstDifference(child.height, "ancestry", "invalid start height")
        prior = child.ancestor(height)
        try:
            proofs.ancestry(_wire(wire), prior, child.id, checked=child)
        except ValueError as error:
            raise FirstDifference(child.height, "ancestry", str(error)) from error


def check_trace(source, *, network=None, checkpoint=None, sha256=None, resources=None):
    """Replay the supplied ordered suffix and return its last checked parent."""
    if sha256 is not None:
        source.seek(0)
        if file_digest(source, "sha256").hexdigest() != sha256:
            raise FirstDifference(None, "sha256", "container checksum differs")
        source.seek(0)
    network = Network() if network is None else network
    parent = network.parent if checkpoint is None else checkpoint
    try:
        origin = json.loads(source.readline(), object_pairs_hook=_mapping)
        _fields(origin, ("version", "genesis", "start"))
        if type(origin["version"]) is not int or origin["version"] != 1:
            raise ValueError("container version")
        if _wire(origin["genesis"], 32) != network.id or parent.ids[0] != network.id:
            raise ValueError("genesis pin")
        if _wire(origin["start"], 32) != parent.id:
            raise ValueError("checkpoint pin")
    except (ValueError, TypeError) as error:
        raise FirstDifference(None, "origin", str(error)) from error
    for line in source:
        height, stage = parent.height + 1, "record"
        try:
            record = json.loads(line, object_pairs_hook=_mapping)
            _fields(record, ("header", "body", "id", "state", "comparisons"),
                    ("payloads", "staged", "siblings", "settlement", "ancestry"))
            header, body, payloads, staged = _inputs(record)
            siblings = {}
            for sibling in record.get("siblings", ()):
                _fields(sibling, ("header", "body"), ("payloads", "staged"))
                inputs = _inputs(sibling)
                bid = H("block-header", inputs[0])
                if bid in siblings:
                    raise ValueError("duplicate sibling")
                siblings[bid] = inputs
            stage = "replay"
            checked = replay.replay(network, parent, body, payloads, header=header, staged=staged,
                                    siblings=siblings, all_items=True, resources=resources)
            child = checked.child
            _claimed(record, child.id, height, "id")
            _claimed(record, child.state, height, "state")
            stage = "commitments"
            _commitments(body, checked, record["comparisons"])
            stage = "proofs"
            _proofs(record, checked)
        except FirstDifference:
            raise
        except Pending as error:
            raise Pending(f"height {height} {stage}: {error}") from error
        except (ValueError, TypeError) as error:
            raise FirstDifference(height, stage, str(error)) from error
        parent = child
        del checked
    return parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path)
    parser.add_argument("--sha256", help="expected hex digest of the complete file")
    parser.add_argument("--profile", type=Path, help="trusted isolated test approvals")
    args = parser.parse_args()
    try:
        network = None
        if args.profile is not None:
            changes = []
            for pin in json.loads(args.profile.read_bytes(), object_pairs_hook=_mapping):
                _fields(pin, ("families", "report", "spec"))
                registry = Registry(tuple(Family(*row) for row in pin["families"]))
                changes.append((registry, pin["report"].encode(), pin["spec"].encode()))
            if not changes:
                raise ValueError("empty isolated profile")
            network = Network._for_profile_tests(changes)
        with args.trace.open("rb") as source:
            tip = check_trace(source, network=network, sha256=args.sha256)
    except Pending as error:
        parser.exit(2, f"Pending: {error}\n")
    except (ValueError, TypeError, OSError) as error:
        parser.exit(1, f"{error}\n")
    print(f"Checked through height {tip.height} ({tip.id.hex()})")


if __name__ == "__main__":
    main()
