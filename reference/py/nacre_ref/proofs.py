"""12. Direct block inclusion, ancestry and snapshot paths."""
from contextlib import closing, contextmanager, nullcontext
from dataclasses import dataclass
import os
from threading import Lock
from .catalog import rows as draw_rows
from .consensus import HEADER_BYTES, V6, V7, V8, Header, Pending, SafetyHeader, TestHeader, check_splits, puzzle_values, rule_values
from .nbe import (H, MAX_U64, HashSink, Reader, SpanReader, V1, V2, blob, list_branch,
                  read_list_proof, require, root, seq, u8, u16, u32, u64, varint)
from .node_stream import PART_BYTES, STREAM_MEMORY, _write, part_count
from .fees import fee_rate
from .parameters import defaults
from .transactions import ExamLimits, ExamOpen, read_signed

LIST_PATH_BYTES = 19 + 64 * 32
ANCESTRY_HEADERS = 128
RECEIPT_BYTES = 113
PART_PROOF_BYTES = 1050680
SAFETY_ITEM_DISPUTE_BYTES = 2654


def safety_item_location(data, *, rows=None):
    """Parse a founding item and its canonical list-path envelope."""
    from .consensus import FOUNDING_ROWS
    from .exam import SAFETY_JOBS, SAFETY_KIND
    from .replay import SafetyItem
    from .verification import list_proof_length

    r = Reader(data, SAFETY_ITEM_DISPUTE_BYTES)
    r.version(u16(4))
    block, item = r.take(32), SafetyItem.read(r, rows=rows)
    start = r.pos
    r.version()
    index, count = r.uint(8), r.uint(8)
    require(index < count and any(count % width == 0 and index % width == item.position
                                 and ((item.position >= width - SAFETY_JOBS) == (item.kind == SAFETY_KIND))
                                 and (item.kind != SAFETY_KIND or item.ordinal == item.position - width + SAFETY_JOBS)
                                 for width in (FOUNDING_ROWS if rows is None else (rows,))),
            "safety proof location")
    depth = r.count(64, 32)
    require(depth == list_proof_length(index, count), "safety path length")
    r.take(32*depth)
    r.finish()
    return block, item, r.range_bytes(start, r.pos), index, count


def bind_safety_item(data, header, table):
    require(header._version == V8 and header.item_root == table.root, "safety proof origin")
    block, item, path, index, count = safety_item_location(data, rows=table.rows)
    require(block == header.id and count == header.item_count == len(table.items)
            and table.items[index] == item, "safety proof row")
    pair = table.pairs[index // table.rows]
    r = Reader(path)
    read_list_proof(r, item.digest(pair), header.item_root, index, count, count)
    r.finish()
    return index, pair, item


def verify_part_proof(data, header, index):
    """Verify one raw package part at the requested logical offset."""
    count = part_count(header.package_bytes)
    require(type(index) is int and 0 <= index < count, "part index")
    r = Reader(data, PART_PROOF_BYTES)
    r.version()
    require(r.take(32) == header.id, "part target")
    length = min(PART_BYTES, header.package_bytes - index * PART_BYTES)
    require(r.count(PART_BYTES) == length, "part length")
    content = r.take(length)
    read_list_proof(r, content, header.part_root, index, count, count)
    r.finish()
    return content


def _read_at(fd, length, offset, lock):
    """One positional read, as os.pread does it.

    Windows has no pread. There the read seeks under the index's lock and
    then restores the file position, where the index writer appends.
    """
    pread = getattr(os, "pread", None)
    if pread is not None:
        return pread(fd, length, offset)
    with lock:
        position = os.lseek(fd, 0, os.SEEK_CUR)
        try:
            os.lseek(fd, offset, os.SEEK_SET)
            return os.read(fd, length)
        finally:
            os.lseek(fd, position, os.SEEK_SET)


class _ListPaths:
    """Disk-backed levels with odd promotion and optional leaf locations."""

    def __init__(self, file, levels, leaf_bytes):
        self.file, self.levels, self.leaf_bytes = file, levels, leaf_bytes
        self.count = levels[0][1]
        self._lock = Lock()

    def read(self, offset, length):
        try:
            data = _read_at(self.file.fileno(), length, offset, self._lock)
        except (OSError, OverflowError) as error:
            raise Pending("local proof index") from error
        if len(data) != length:
            raise Pending("short proof index")
        return data

    def node(self, depth, index):
        offset, _, width = self.levels[depth]
        return self.read(offset + width * index, 32)

    def location(self, index):
        require(self.leaf_bytes == 48, "proof index location")
        raw = self.read(self.leaf_bytes * index + 32, 16)
        return int.from_bytes(raw[:8], "little"), int.from_bytes(raw[8:], "little")

    def paths(self, first, length):
        require(0 < length <= self.count - first and 0 <= first, "list proof location")
        # A contiguous multiproof needs only the requested leaves and at
        # most two outside siblings per level. Expand it into wire paths.
        start = first
        nodes = [self.node(0, index) for index in range(first, first + length)]
        layers = []
        for depth, (_, count, _) in enumerate(self.levels[:-1]):
            stop = start + len(nodes)
            if start & 1:
                start -= 1
                nodes.insert(0, self.node(depth, start))
            if stop & 1 and stop < count:
                nodes.append(self.node(depth, stop))
            layers.append((start, nodes))
            parents = [H("merkle-node", nodes[i] + nodes[i + 1]) for i in range(0, len(nodes) - 1, 2)]
            if len(nodes) & 1:
                parents.append(nodes[-1])
            nodes = parents
            start //= 2
        require(nodes == [self.node(len(layers), 0)], "proof index root")
        for index in range(first, first + length):
            siblings, pos = [], index
            for (start, nodes), (_, count, _) in zip(layers, self.levels):
                other = pos ^ 1
                if other < count:
                    siblings.append(nodes[other - start])
                pos //= 2
            yield V1 + u64(index) + u64(self.count) + seq(siblings, 64)


@contextmanager
def _list_paths(leaves, count, expected, resources, *, locations=False):
    """Scan retained leaves once and admit the complete index before writing."""
    require(0 < count <= MAX_U64, "proof index count")
    if resources is None:
        raise Pending("unknown local proof capacity")
    leaf_bytes = 48 if locations else 32
    with resources.hold(memory=STREAM_MEMORY):
        levels, size, n, width = [], 0, count, leaf_bytes
        while True:
            levels.append((size, n, width))
            size += n * width
            if n == 1:
                break
            n, width = (n + 1) // 2, 32
        with resources.temporary(size) as file:
            paths = _ListPaths(file, levels, leaf_bytes)
            seen = 0
            try:
                for entry in leaves:
                    require(seen < count and len(entry) == leaf_bytes, "proof index leaf")
                    _write(file, entry)
                    seen += 1
                require(seen == count, "proof index count")
                for depth, (_, n, _) in enumerate(levels[:-1]):
                    for left in range(0, n, 2):
                        node = paths.node(depth, left)
                        if left + 1 < n:
                            node = H("merkle-node", node + paths.node(depth, left + 1))
                        _write(file, node)
                require(paths.node(len(levels) - 1, 0) == expected, "proof index root")
            except OSError as error:
                raise Pending("local proof index") from error
            yield paths


@dataclass(frozen=True)
class PartProofs:
    header: Header
    package: object
    paths: _ListPaths
    resources: object

    @classmethod
    @contextmanager
    def open(cls, header, package, resources):
        require(package.length == header.package_bytes, "package length")
        if resources is not package._resources:
            raise Pending("package uses a different capacity pool")
        count = part_count(package.length)

        def leaves():
            for index in range(count):
                length = min(PART_BYTES, package.length - index * PART_BYTES)
                digest = HashSink("merkle-leaf", length)
                with closing(package.part(index)) as chunks:
                    for chunk in chunks:
                        digest.write(chunk)
                yield digest.digest()

        with (closing(leaves()) as source,
              _list_paths(source, count, header.part_root, resources) as paths):
            yield cls(header, package, paths, resources)

    def get(self, index):
        require(type(index) is int and 0 <= index < self.paths.count, "part index")
        length = min(PART_BYTES, self.header.package_bytes - index * PART_BYTES)
        with self.resources.hold(memory=3 * length + STREAM_MEMORY):
            content = b"".join(self.package.part(index))
            path, = self.paths.paths(index, 1)
            wire = V1 + self.header.id + blob(content, PART_BYTES) + path
            verify_part_proof(wire, self.header, index)
            return wire


@dataclass(frozen=True)
class ComparisonProofs:
    """Serve public item paths from a retained, checked historical table."""

    header: Header
    table: object
    context: object
    layout: object
    paths: _ListPaths
    resources: object

    @classmethod
    @contextmanager
    def open(cls, header, table, resources):
        from .node_rows import result_prefix
        from .verification import ComparisonContext, item_result_id

        require(table.pairs and table.root == header.item_root, "item root")
        if resources is None or getattr(table, "resources", None) not in (None, resources):
            raise Pending("comparison proof capacity pool")
        if header._version == V8:
            require(header.item_count == len(table.items) == len(table.pairs) * table.rows, "safety comparison count")
            source = (H("merkle-leaf", digest) for digest in table._ids())
            with closing(source), _list_paths(source, header.item_count, header.item_root, resources) as paths:
                yield cls(header, table, None, None, paths, resources)
            return

        def leaves():
            if not layout.wide:
                for index, row in enumerate(table.items):
                    yield H("merkle-leaf", table.pairs[index // layout.rows].digest(row))
                return
            for offset, pair in enumerate(table.pairs):
                prefix = result_prefix(layout, pair.before.id, pair.after.id)
                reader = table.source
                debit = reader.data.reserve_reader() if isinstance(reader, SpanReader) else nullcontext()
                with debit, closing(table._row_ranges(offset)) as ranges:
                    for start, end in ranges:
                        row = reader.view(start, end) if isinstance(reader, SpanReader) else memoryview(reader.data)[start:end]
                        yield H("merkle-leaf", item_result_id(prefix, row)) + u64(start) + u64(end)

        with resources.hold(memory=1024 + 64 * (len(table.pairs) + 1)):
            endpoints = (table.pairs[0].before.id, *(pair.after.id for pair in table.pairs))
            context = ComparisonContext(header.id, table.pairs[0].draw, endpoints, table.pairs[0].number == 0)
            layout = context.layout(header)
            with (closing(leaves()) as source,
                  _list_paths(source, header.item_count, header.item_root, resources, locations=layout.wide) as paths):
                yield cls(header, table, context, layout, paths, resources)

    def _items(self, first, length):
        from .verification import DISPUTE_BYTES, WIDE_DISPUTE_BYTES

        safety = self.header._version == V8
        wide = not safety and self.layout.wide
        reader = self.table.source if wide else None
        block = self.header.id
        cap = SAFETY_ITEM_DISPUTE_BYTES if safety else WIDE_DISPUTE_BYTES if wide else DISPUTE_BYTES
        version = u16(4) if safety else self.layout.version
        debit = reader.data.reserve_reader() if isinstance(reader, SpanReader) else nullcontext()
        with debit:
            for index, path in enumerate(self.paths.paths(first, length), first):
                if reader is not None:
                    start, end = self.paths.location(index)
                    require(end - start + 34 + len(path) <= cap, "item dispute size")
                    row = b"".join(reader.chunks(start, end))
                else:
                    row = self.table.items[index].encode()
                wire = version + block + row + path
                require(len(wire) <= cap, "item dispute size")
                yield wire

    def item(self, index):
        from .verification import DISPUTE_BYTES, WIDE_DISPUTE_BYTES

        require(type(index) is int and 0 <= index < self.header.item_count, "item index")
        cap = (SAFETY_ITEM_DISPUTE_BYTES if self.header._version == V8
               else WIDE_DISPUTE_BYTES if self.layout.wide else DISPUTE_BYTES)
        with self.resources.hold(memory=3 * cap + STREAM_MEMORY):
            wire, = self._items(index, 1)
            return wire

    def get(self, index, *, single=False):
        from .verification import (COMPARISON_BYTES, COMPARISON_PAGE_ROWS, DISPUTE_BYTES,
                                   WIDE_DISPUTE_BYTES, comparison_range)

        if self.header._version == V8:
            require(type(index) is int and 0 <= index < self.header.item_count, "safety comparison location")
            rows = self.table.rows
            offset, first = divmod(index, rows)
            pair = self.table.pairs[offset]
            length = 1 if single else min(COMPARISON_PAGE_ROWS, rows - first)
            with self.resources.hold(memory=3 * length * SAFETY_ITEM_DISPUTE_BYTES + STREAM_MEMORY):
                prefix = (u16(3) + self.header.id + pair.draw.id + pair.before.id + pair.after.id
                          + u64(offset) + u64(first))
                wire = prefix + seq(self._items(index, length), COMPARISON_PAGE_ROWS)
                require(len(wire) <= COMPARISON_BYTES, "safety comparison size")
                return wire
        offset, position, length, first = comparison_range(self.header, index, single, self.layout)
        pair = self.context.comparison(offset)
        cap = WIDE_DISPUTE_BYTES if self.layout.wide else DISPUTE_BYTES
        with self.resources.hold(memory=3 * length * cap + 512 * length + STREAM_MEMORY):
            prefix = (V2 if self.layout.wide else V1) + self.header.id + pair.draw.id + pair.before + pair.after
            if self.layout.wide:
                prefix += u64(offset) + u64(position)
            limit = COMPARISON_PAGE_ROWS if self.layout.wide else self.layout.rows
            wire = prefix + seq(self._items(first, length), limit)
            require(len(wire) <= COMPARISON_BYTES, "comparison proof size")
            return wire


@dataclass(frozen=True)
class Settlement:
    """Anchor all three paths to the same checked work header."""
    header: Header
    settings: dict | None = None

    @classmethod
    def at(cls, selected):
        require(selected.height > 0 and selected.header is not None and selected.header.id == selected.id,
                "settlement header")
        require(selected.header._version == u16(selected.column.version), "version")
        return cls(selected.header, selected.book.settings)

    @property
    def version(self):
        return {V7: u16(3), V8: u16(4)}.get(self.header._version, V2)

    @property
    def tx_limit(self):
        return 34 + self._limit(8, "LargeTxBytes") + 2 * LIST_PATH_BYTES

    def _limit(self, owner, name):
        return self.settings[owner, name][0] if self.settings is not None else defaults()[owner, name][2]

    def build(self, signed, summary, index):
        h = self.header
        require(type(index) is int and 0 <= index < h.tx_count <= self._limit(6, "BlockTx"), "transaction location")
        require(len(signed) <= self._limit(8, "LargeTxBytes"), "signed transaction size")
        paths = []
        for column, expected in (("ids", h.tx_root), ("witnesses", h.witness_root), ("receipts", h.receipt_root)):
            items = summary[column]
            require(len(items) == h.tx_count, "transaction count")
            digest, path = list_branch(items, index, h.tx_count)
            require(digest == expected, "transaction roots")
            paths.append(path)
        tx = self.version + h.id + signed + paths[0] + paths[1]
        encoded = summary["receipts"][index]
        require(len(encoded) <= RECEIPT_BYTES + (2 if self.header._version == V8 else 0), "receipt size")
        receipt = self.version + tx + encoded + paths[2]
        self.verify_receipt(receipt, summary["ids"][index], index)
        return tx, receipt

    def _inclusion(self, r, tx_id, index):
        h = self.header
        r.version(self.version)
        require(r.take(32) == h.id, "wrong-branch")
        maximum = self._limit(6, "BlockTx")
        require(type(index) is int and 0 <= index < h.tx_count <= maximum, "transaction location")
        start = r.pos
        tx, _, _, bundle = read_signed(r, ExamLimits(settings=self.settings, policy={V7: 1, V8: 2}.get(h._version, 0)))
        core = tx.encode()
        require(r.data[start + 2:r.pos - len(bundle) + 2] == core, "transaction encoding")
        require(tx.net == h.net and H("tx", core) == tx_id, "transaction")
        read_list_proof(r, tx_id, h.tx_root, index, h.tx_count, maximum)
        read_list_proof(r, H("tx-witness", bundle), h.witness_root, index, h.tx_count, maximum)
        return tx

    def verify_tx(self, data, tx_id, index):
        r = Reader(data, self.tx_limit)
        tx = self._inclusion(r, tx_id, index)
        r.finish()
        return tx

    def verify_receipt(self, data, tx_id, index):
        founding = self.header._version == V8
        r = Reader(data, 2 + self.tx_limit + RECEIPT_BYTES + (2 if founding else 0) + LIST_PATH_BYTES)
        r.version(self.version)
        tx = self._inclusion(r, tx_id, index)
        start = r.pos
        r.version(V2 if founding else V1)
        require(r.take(32) == tx_id, "receipt transaction")
        status = r.tag((0, 1, 2))
        failed = r.option(lambda: r.uint(2))
        require((failed is None) == (status == 0) and (failed is None or failed < len(tx.actions)))
        units, fee, tip = r.uint(8), r.uint(16), r.uint(16)
        rate = fee_rate(fee, units)
        require(0 < units <= tx.limit and rate is not None and rate <= tx.max_base)
        require(tip == tx.tip and (status != 2 or units == tx.limit))
        if not status and isinstance(tx.actions[0], ExamOpen):
            require(r.varint() == 1 and r.take(32) == tx_id and r.blob(256) in (V1+b"\0", V1+b"\1"))
        else:
            require(r.varint() == 0, "events")
        if founding:
            outcome = r.option(lambda: r.tag((0, 1, 2, 3)))
            action = tx.actions[0].encode()[0] if not isinstance(tx.actions[0], tuple) else None
            require((outcome is not None) == (status == 0 and action == 59), "safety receipt outcome")
        receipt = data[start:r.pos]
        read_list_proof(r, receipt, self.header.receipt_root, index, self.header.tx_count, self._limit(6, "BlockTx"))
        r.finish()
        return receipt


def build_ancestry(prior, checked):
    """Produce one forward page from an already checked descendant."""
    count = checked.height - prior.height
    require(1 <= count <= ANCESTRY_HEADERS, "ancestry count")
    require(checked.ids[prior.height] == prior.id
            and (checked.splits == prior.splits or prior.column.version == 8), "ancestry context")
    limit, = rule_values(prior.book.settings, 6, "ObjectLimit")
    version = u16(checked.column.version)
    length = 34 + len(varint(count))
    headers = []
    for _ in range(count):
        require(checked is not None and checked.header is not None, "ancestry context")
        header = checked.header
        require(header.id == checked.id and header._version == u16(checked.column.version), "ancestry context")
        encoded = header.encode()
        length += len(encoded)
        require(length <= limit, "ancestry size")
        headers.append(encoded)
        checked = checked.previous
    require(checked is not None and checked.id == prior.id, "ancestry context")
    return version + prior.id + seq(reversed(headers), ANCESTRY_HEADERS)


def ancestry(raw, prior, expected, *, checked=None):
    """Verify a page from checked history, with an optional checked prefix through an activation."""
    object_limit, = rule_values(prior.book.settings, 6, "ObjectLimit")
    r = Reader(raw, min(object_limit, 36 + ANCESTRY_HEADERS * defaults()[6, "HeaderBytes"][2]))
    version = r.take(2)
    founding = prior.column.version == 8
    require(version in ((V8,) if founding else (V6, V7)), "version")
    require(r.take(32) == prior.id, "wrong-branch")
    ids, times, work = prior.ids, prior.times, prior.work[-1]
    count = r.count(ANCESTRY_HEADERS, HEADER_BYTES)
    require(count > 0, "ancestry count")
    if checked is not None:
        require(prior.height <= checked.height <= prior.height + count
                and checked.ids[prior.height] == prior.id
                and (checked.splits == prior.splits or founding), "ancestry context")
    branch = checked or prior
    contexts = {}
    while checked is not None and checked.height > prior.height:
        contexts[checked.height] = checked
        checked = checked.previous
        require(checked is not None, "ancestry context")
    # A proposal locked in the unchecked suffix needs another full upgrade
    # window before activation, which is longer than a proof page.
    locked = {row.activation for row in prior.book.proposals.values() if row.activation is not None}
    locked.update(choice.height for choice in branch.splits)
    active = prior
    work_inputs = []
    for i in range(count):
        height = len(ids)
        net = branch.net_at(height)
        selected = contexts.get(height)
        if selected is None:
            if height in locked:
                # Check the domain and link before asking for the checked transition.
                prefix = r.bounded(2 + 8 + 32 + 8 + 32)
                require(prefix.take(2) in ((V8,) if founding else (V6, V7)), "version")
                require(prefix.take(8) == net and prefix.take(32) == ids[0]
                        and prefix.uint(8) == height and prefix.take(32) == ids[-1], "wrong-branch")
                raise Pending("missing ancestry rules")
            selected = active
        column = selected.column
        header_version = u16(column.version)
        if i == count - 1:
            require(version == header_version, "version")
        if header_version == V8:
            header = SafetyHeader.read(r, rows=draw_rows(active.book.exams.base.pool_policy))
        else:
            codec = {V6: Header, V7: TestHeader}[header_version]
            header = codec._read(r)
        require(header.height == height and header.net == net and header.genesis == ids[0]
                and header.parent == ids[-1], "wrong-branch")
        next_ids = ids + (header.id,)
        check_splits(branch.splits, next_ids, net, genesis_net=prior.net_at(0))
        if height in contexts:
            require(selected.id == next_ids[-1], "wrong-branch")
        header.check_ancestry_rules(active.book.settings, selected.book.settings,
                                    column.commitments)
        work_inputs.append((header, ids, times, work, net, active.book.settings))
        ids = next_ids
        times += (header.time_ms,)
        work = header.work
        active = selected
    r.finish()
    require(ids[-1] == expected, "wrong-branch")
    for header, prefix, clock, previous_work, net, settings in work_inputs:
        header.check_work(prefix, clock, previous_work, net, puzzle_values(settings))
    return list(ids[-count:])


def _snapshot_prefix(parent, upgrade_state):
    require(parent.state[-32:] == H("upgrade-state", upgrade_state) and parent.state[:2] == V2)
    require(parent.state[2:34] == parent.book.committed_root() and parent.supply == parent.book.total)
    if parent.height:
        require(parent.id == parent.header.id and H("state", parent.state) == parent.header.state
                and parent.header.model == parent.model.id and parent.header.rules == parent.rules)
    return V2 + parent.net + u64(parent.height) + parent.id + parent.state + parent.model.id + parent.rules


def snapshot_id_limit(space):
    """12 id:bytes<64>, except the exact 98-byte coverage tuple of space 34."""
    return 98 if space == 34 else 64


def _snapshot_leaves(parent):
    leaves = parent.book.indexed()
    yield V1 + u64(len(leaves))
    for _, (space, key), value in leaves:
        require(len(key) <= snapshot_id_limit(space) and len(value) <= PART_BYTES, "snapshot leaf")
        yield u8(space) + varint(len(key)) + key + varint(len(value))
        yield value


def _snapshot_parts(parent, upgrade_state):
    streams = _snapshot_leaves(parent), (upgrade_state,), parent.model.manifest_parts()
    for kind, stream in enumerate(streams):
        buf = bytearray()
        i = 0
        for chunk in stream:
            data = memoryview(chunk)
            while data:
                take = min(PART_BYTES - len(buf), len(data))
                buf.extend(data[:take])
                data = data[take:]
                if len(buf) == PART_BYTES:
                    yield u8(kind) + u64(i), bytes(buf)
                    i += 1
                    buf.clear()
        if buf:
            yield u8(kind) + u64(i), bytes(buf)


def _snapshot_ref(location, part):
    return location + u32(len(part)) + H("snapshot-part", part)


def snapshot(parent, upgrade_state):
    """Construct 12 streams from checked state. History indexes still require branch replay."""
    prefix = _snapshot_prefix(parent, upgrade_state)
    refs, parts = [], []
    for location, part in _snapshot_parts(parent, upgrade_state):
        refs.append(_snapshot_ref(location, part))
        parts.append(part)
    return prefix + root(refs) + u64(len(refs)), refs, parts


def verify_snapshot(index, parts, parent, upgrade_state, *, resources=None):
    """Only import against an authenticated history, never infer trust from an index."""
    memory = STREAM_MEMORY + 4 * PART_BYTES
    with resources.hold(memory=memory) if resources is not None else nullcontext():
        prefix = _snapshot_prefix(parent, upgrade_state)
        require(len(index) == len(prefix) + 40 and index.startswith(prefix), "snapshot index")
        claimed = int.from_bytes(index[-8:], "little")
        supplied = iter(parts)
        missing = object()
        count = 0

        def refs():
            nonlocal count
            for location, original in _snapshot_parts(parent, upgrade_state):
                require(count < claimed, "snapshot part count")
                part = next(supplied, missing)
                require(isinstance(part, (bytes, bytearray, memoryview)) and len(part) == len(original),
                        "snapshot part length")
                expected = _snapshot_ref(location, original)
                require(_snapshot_ref(location, part) == expected, "snapshot part digest")
                count += 1
                yield expected

        require(root(refs()) == index[-40:-8], "snapshot parts root")
        require(count == claimed and next(supplied, missing) is missing, "snapshot part count")
    return H("snapshot-index", index)


def snapshot_page(data, snapshot, start, parts_root, part_count):
    """12 §4.2. Authenticate one consecutive page against the caller's SnapshotIndex."""
    r = Reader(data)
    r.version()
    require(r.take(32) == snapshot and r.uint(8) == start, "snapshot page")
    count = r.count(128, 45 + 19)
    require(count and start + count <= part_count < 2**64, "snapshot range")
    refs = []
    for i in range(start, start + count):
        begin = r.pos
        ref = r.tag((0, 1, 2)), r.uint(8), r.uint(4), r.take(32)
        require(0 < ref[2] <= 1048576, "part length")
        read_list_proof(r, data[begin:r.pos], parts_root, i, part_count, part_count)
        refs.append(ref)
    r.finish()
    return refs
