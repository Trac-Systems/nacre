"""05/06 streaming row codec for a resolved draw and consecutive models."""
from dataclasses import dataclass, field
from itertools import chain, pairwise
from struct import iter_unpack

from .consensus import Pending
from .exam import (SAFETY_PAIR_BYTES, SAFETY_RESULT, Policy1Draw, SafetyDraw, ScoreProjection,
                   check_count, check_item_histories, check_row, encode_row, read_checked_row)
from .model import MAX_U64, MAX_U128, V
from .nbe import SpanReader, V2, hash_parts, require, root, seq, u8, u32, u64
from .outcome import BASE_ROWS, FACTORS


class RowLayout:
    def __init__(self, draw):
        if draw is None:
            raise Pending("missing policy 1 draw")
        self.safety = isinstance(draw, SafetyDraw)
        self.wide = self.safety or isinstance(draw, Policy1Draw)
        if self.wide and not self.safety and draw.schedule is None:
            raise Pending("missing policy 1 schedule")
        require(len(draw.jobs) == len(draw.ordinals) == BASE_ROWS, "stored draw rows")
        self.draw = draw
        self.rows = draw.rows if self.safety else draw.schedule.rows if self.wide else BASE_ROWS
        require(BASE_ROWS <= self.rows <= MAX_U64, "draw row count")
        self.width = 8 if self.wide else 2
        self.header_bytes = 13 + self.width
        self.version = SAFETY_RESULT if self.safety else b"\x03\x00" if self.wide else V2

    def recipe(self, position):
        if self.safety:
            return self.draw.recipe(position)
        require(0 <= position < self.rows, "item index")
        if position < BASE_ROWS:
            kind = self.draw.jobs[position][0]
            return kind, self.draw.ordinals[position], 64 if kind >= 17 else 0
        key = self.draw.generated_job(position)
        return 25, key.ordinal, 128 * FACTORS[key.level]

    def recipes(self):
        for position in range(BASE_ROWS):
            yield self.recipe(position)
        if self.safety:
            for position in range(BASE_ROWS, self.rows):
                yield self.recipe(position)
        elif self.wide:
            for band in self.draw.schedule.bands:
                for ordinal in range(band.quota):
                    yield 25, ordinal, band.output_ids

    def pair_bounds(self):
        if self.safety:
            return SAFETY_PAIR_BYTES
        if not self.wide:
            return 54_856, 70_984
        maximum = 80_248 + sum(band.quota * (43 + 1024 * band.factor)
                               for band in self.draw.schedule.bands)
        return 64_120 + 49 * (self.rows - BASE_ROWS), maximum


def checked_item_count(rows, pairs):
    require(0 <= rows <= MAX_U64 and 0 <= pairs <= MAX_U64, "item count inputs")
    total = rows * pairs
    require(total <= MAX_U64, "item count overflow")
    return total


def result_prefix(layout, before, after):
    draw = layout.draw.id
    require(len(draw) == len(before) == len(after) == 32, "result IDs")
    return layout.version + draw + before + after


def encode_bound_item(item, draw):
    layout = RowLayout(draw)
    kind, ordinal, cap = layout.recipe(item.position)
    require((item.kind, item.ordinal) == (kind, ordinal), "draw row")
    require(type(item.comparison) is int and 0 <= item.comparison <= MAX_U64, "item comparison")
    check_row(kind, item.baseline)
    check_row(kind, item.child)
    check_item_histories(item, cap)
    histories = b""
    if cap:
        histories = seq(map(u32, item.before_ids), cap) + seq(map(u32, item.after_ids), cap)
    position = item.position.to_bytes(layout.width, "little")
    return (u64(item.comparison) + position + u8(kind) + u32(ordinal)
            + encode_row(item.baseline) + encode_row(item.child) + histories)


def _read_header(r, layout, comparison, position, recipe):
    require(r.uint(8) == comparison, "item comparison")
    require(r.uint(layout.width) == position, "item position")
    kind, ordinal, _ = recipe
    require(r.uint(1) == kind and r.uint(4) == ordinal, "draw row")


def _score_bytes(r, kind):
    start = r.pos
    read_checked_row(r, kind)
    return r.data[start:r.pos]


def _read_history(r, cap):
    count = r.count(cap, 4)
    require(count > 0, "history count")
    start = r.pos
    r.skip(4 * count)
    return start, r.pos


def _tokens(r, history):
    for data in r.chunks(*history, unit=4):
        for token, in iter_unpack("<I", data):
            require(token < V, "history ID")
            yield token


def _endpoints(r, recipe):
    kind, _, cap = recipe
    left_score = _score_bytes(r, kind)
    right_score = _score_bytes(r, kind)
    left_history = _read_history(r, cap) if cap else (r.pos, r.pos)
    right_history = _read_history(r, cap) if cap else (r.pos, r.pos)
    return left_score, right_score, left_history, right_history


def _previous_child(r, layout, recipe):
    kind, _, cap = recipe
    score_size = 9 + 8 * check_count(kind)
    r.skip(layout.header_bytes + score_size)
    child = r.take(score_size)
    if cap:
        before_count = r.count(cap, 4)
        r.skip(4 * before_count)
    return child, _read_history(r, cap) if cap else (r.pos, r.pos)


def read_bound_item(r, pair, position):
    layout = RowLayout(pair.draw)
    recipe = layout.recipe(position)
    row = r.bounded(r.end - r.pos)
    _read_header(row, layout, pair.number, position, recipe)
    left, right = read_checked_row(row, recipe[0]), read_checked_row(row, recipe[0])
    kind, ordinal, cap = recipe
    histories = ()
    if cap:
        histories = tuple(_tokens(row, _read_history(row, cap))), tuple(_tokens(row, _read_history(row, cap)))
    item = (pair.number, position, kind, ordinal, left, right, *histories)
    r.pos = row.pos
    return item


@dataclass(frozen=True)
class PairCommitment:
    start: int
    end: int
    before_scores: bytes
    after_scores: bytes
    _admission: object = field(default=None, compare=False, repr=False)


def check_comparison_inputs(pairs):
    for pair in pairs:
        if pair.draw is None:
            raise Pending("missing policy 1 draw")
        if isinstance(pair.draw, Policy1Draw) and pair.draw.schedule is None:
            raise Pending("missing policy 1 schedule")
        if pair.before is None or pair.after is None:
            raise Pending("missing policy 1 comparison inputs")


def _comparison_layout(pairs):
    check_comparison_inputs(pairs)
    first = pairs[0]
    layout = RowLayout(first.draw)
    require(first.number in (0, 1), "comparison order")
    if first.number == 0:
        require(len(pairs) == 1 and (layout.safety or layout.rows == BASE_ROWS), "migration comparison")
    for j, pair in enumerate(pairs, first.number):
        require(pair.number == j, "comparison order")
        require(pair.draw.id == first.draw.id and RowLayout(pair.draw).version == layout.version,
                "changed-draw")
        if layout.safety:
            require(pair.draw.migration == (j == 0), "migration comparison draw")
    for earlier, later in pairwise(pairs):
        require(earlier.after.id == later.before.id, "prefix model")
    return layout


def scan_items(reader, pairs, count, expected_root):
    """Scan an immutable, authenticated row-list range ending at reader.end.

    The caller supplies the executed comparisons, header count and root.
    Publish offsets and Scores IDs only after consuming and binding the range.
    History verdicts and model replay are separate checks.
    """
    require(0 <= reader.pos <= reader.end <= MAX_U128, "item range offsets")
    length = reader.end - reader.pos
    require(length <= MAX_U64, "item range length")
    if isinstance(reader, SpanReader):
        with reader.view(reader.pos, reader.end).reserve_reader():
            return _scan_items(reader, pairs, count, expected_root)
    return _scan_items(reader, pairs, count, expected_root)


def _scan_items(reader, pairs, count, expected_root):
    length = reader.end - reader.pos
    rows = reader.bounded(length)
    layout = _comparison_layout(pairs) if pairs else None
    total = checked_item_count(layout.rows, len(pairs)) if layout else 0
    require(count == total == rows.varint(), "item count")
    minimum, maximum = layout.pair_bounds() if layout else (0, 0)
    require(minimum * len(pairs) <= rows.end - rows.pos <= maximum * len(pairs), "item length")
    previous = rows.bounded(0)
    commitments = []

    def result_ids():
        for j, pair in enumerate(pairs):
            start = rows.pos
            current = rows.bounded(min(maximum, rows.end - start - minimum * (len(pairs) - j - 1)))
            before = ScoreProjection(layout.draw, pair.before.id).hasher() if j == 0 else None
            after = ScoreProjection(layout.draw, pair.after.id).hasher()
            prefix = result_prefix(layout, pair.before.id, pair.after.id)
            for position, recipe in zip(range(layout.rows), layout.recipes(), strict=True):
                item_start = current.pos
                _read_header(current, layout, pair.number, position, recipe)
                left, right, left_history, right_history = _endpoints(current, recipe)
                for _ in chain(_tokens(current, left_history), _tokens(current, right_history)):
                    pass
                if j:
                    shared, shared_history = _previous_child(previous, layout, recipe)
                    require(left == shared and left_history[1] - left_history[0] == shared_history[1] - shared_history[0]
                            and all(a == b for a, b in zip(current.chunks(*left_history),
                                                          previous.chunks(*shared_history), strict=True)),
                            "prefix result")
                else:
                    before.update(left)
                after.update(right)
                yield hash_parts("exam-result", chain((prefix,), current.chunks(item_start, current.pos)),
                                 len(prefix) + current.pos - item_start)
            if j:
                previous.finish()
            require(minimum <= current.pos - start <= maximum, "item pair length")
            before_id = commitments[-1].after_scores if j else before.digest()
            commitments.append(PairCommitment(start, current.pos, before_id, after.digest()))
            rows.pos = current.pos
            previous.pos, previous.end = start, current.pos

    computed = root(result_ids())
    rows.finish()
    require(computed == expected_root, "item root")
    reader.pos = rows.pos
    return tuple(commitments)
