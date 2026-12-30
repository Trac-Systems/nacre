"""Paired item commitments, private checks and one-item evidence (spec 05 and 06)."""
import secrets
from bisect import bisect_right
from contextlib import ExitStack, closing, contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from itertools import accumulate, chain
from sys import getsizeof
from weakref import finalize

from .catalog import QUOTAS, TEXT_QUOTAS
from .consensus import TEXT_ROWS, Pending, V7, item_total
from .exam import (SAFETY_DISPUTE, SAFETY_DISPUTE_BYTES, SAFETY_KIND, SAFETY_POLICY, SAFETY_SCORES,
                   Draw, Policy1Draw, SafetyDraw, Scores, check_count, check_history, check_row, encode_row,
                   exam_scorer, generated_ids, grade, paired_test, read_checked_row, read_row, safety_dispute,
                   score_item)
from .guards import fixture_text
from .model import Model, V
from .node_jobs import PANEL_RESERVATION_MEMORY, JobReservation, endpoint_memory, job_memory, scorer_memory
from .nbe import (H, MAX_U128, Reader, SpanReader, V1, V2, hash_parts, list_branch, read_list_proof,
                  require, root, seq, u8, u16, u32, u64)
from .node_samples import FULL_CHECK, GROUPS, base_quotas, check_rows, sample_base
from .node_stream import RetainedReservation, Span
from .safety import PROVEN, Proof, Target, decide, run as run_safety
from .scorer import ScoreArithmetic, Work

ROWS = sum(QUOTAS)
_LEGACY_ROW_ENDS = tuple(accumulate(QUOTAS))
_TEXT_ROW_ENDS = tuple(accumulate(TEXT_QUOTAS))
PAIR_BYTES = 70_984
DISPUTE_BYTES = 2648
WIDE_STORED_DISPUTE_BYTES = 2654
FACTOR_ONE_DISPUTE_BYTES = 3168
WIDE_DISPUTE_BYTES = 131168
WIDE_DISPUTE_VERSION = u16(3)
SAFETY_HEADER_VERSION = u16(8)
DISPUTE_SIBLINGS = 64
MAX_ITEMS = (1 << 64) - 1
COMPARISON_PAGE_ROWS = 31
COMPARISON_PAGE_PREFIX = 147
COMPARISON_BYTES = 4194304


def item_result_id(prefix, row):
    """Hash the context followed by the exact row bytes, including both histories."""
    parts = row.chunks() if isinstance(row, Span) else (row,)
    length = row.length if isinstance(row, Span) else len(row)
    return hash_parts("exam-result", chain((prefix,), parts), len(prefix) + length)


@dataclass(frozen=True)
class ItemResult:
    comparison: int
    position: int
    kind: int
    ordinal: int
    baseline: tuple
    child: tuple
    before_ids: tuple = ()
    after_ids: tuple = ()
    # 08 §6.5 sibling row: history ID ranges are unrelated row semantics
    # (spec 08 §6.5). Only the disputed row, read from the evidence, checks them.
    framed_only: bool = field(default=False, compare=False, repr=False)

    def check_histories(self):
        for ids in (self.before_ids, self.after_ids):
            if self.kind >= 17:
                require(1 <= len(ids) <= 64 and (self.framed_only or all(0 <= token < V for token in ids)),
                        "guard history")
            else:
                require(not ids, "unexpected guard history")

    def encode(self, *, draw=None):
        if draw is not None:
            from .node_rows import encode_bound_item

            return encode_bound_item(self, draw)
        self.check_histories()
        histories = (seq(map(u32, self.before_ids), 64) + seq(map(u32, self.after_ids), 64)
                     if self.kind >= 17 else b"")
        return (u64(self.comparison) + u16(self.position) + u8(self.kind) + u32(self.ordinal)
                + encode_row(self.baseline) + encode_row(self.child) + histories)

    @classmethod
    def read(cls, r, *, check_shape=False, sibling=False):
        """With sibling, frame the 05 kind at the row's position (08 §6.5 step 1)."""
        comparison, position, kind, ordinal = r.uint(8), r.uint(2), r.tag(range(len(QUOTAS))), r.uint(4)
        baseline, child = read_row(r), read_row(r)
        histories = (tuple(r.items(lambda: r.uint(4), 64, 4)) for _ in range(2)) if kind >= 17 else ()
        item = cls(comparison, position, kind, ordinal, baseline, child, *histories, framed_only=sibling)
        item.check_histories()
        if sibling:
            require(position < ROWS and kind == bisect_right(_LEGACY_ROW_ENDS, position), "stored kind")
        if check_shape or sibling:
            expected = check_count(item.kind)
            require(len(item.baseline[1]) == len(item.child[1]) == expected, "check count")
        return item

    @classmethod
    def read_bound(cls, r, pair, position):
        from .node_rows import read_bound_item

        return cls(*read_bound_item(r, pair, position))


@dataclass(frozen=True)
class Comparison:
    """Context derived from the trial and applied edits, never supplied by a reporter."""
    number: int
    draw: Draw | Policy1Draw | SafetyDraw
    before: Model
    after: Model
    scorer_definition: bytes | None = None

    def scorers(self):
        return tuple(exam_scorer(model, self.scorer_definition) for model in (self.before, self.after))

    @contextmanager
    def admitted_scorers(self, resources):
        if resources is None:
            yield self.scorers()
        else:
            with ExitStack() as stack:
                scorers = []
                for model in (self.before, self.after):
                    stack.enter_context(resources.hold(memory=scorer_memory(model)))
                    scorers.append(exam_scorer(model, self.scorer_definition, cache_packed=False))
                yield scorers

    def digest(self, item):
        if isinstance(self.draw, (Policy1Draw, SafetyDraw)):
            from .node_rows import RowLayout, result_prefix

            require(item.comparison == self.number, "item index")
            prefix = result_prefix(RowLayout(self.draw), self.before.id, self.after.id)
            return item_result_id(prefix, item.encode(draw=self.draw))
        require(item.comparison == self.number and 0 <= item.position < ROWS, "item index")
        require(item.kind == self.draw.jobs[item.position][0]
                and item.ordinal == self.draw.ordinals[item.position], "draw row")
        check_row(item.kind, item.baseline)
        check_row(item.kind, item.child)
        return H("exam-result", V2 + self.draw.id + self.before.id + self.after.id + item.encode())

    def work(self, position):
        if isinstance(self.draw, SafetyDraw) and position >= self.draw.base_rows:
            self.draw.recipe(position)
            total = sum(Work(model).safety_proof() for model in (self.before, self.after))
            require(total <= MAX_U128, "dispute work overflow")
            return total
        kind, _, data = self.draw.jobs[position]
        lengths = grade(kind, data, None) if 7 <= kind < 17 else ()
        return sum(Work(m).item(kind, lengths) for m in (self.before, self.after))

    def check_work(self, position, *, settings=None):
        load = 500 if settings is None else settings[6, "CheckLoad"][0]
        if position < len(self.draw.jobs):
            kind, _, data = self.draw.jobs[position]
            lengths = grade(kind, data, None) if 7 <= kind < 17 else ()
            return sum(Work(m).check_item(kind, lengths, check_load=load) for m in (self.before, self.after))
        if isinstance(self.draw, SafetyDraw):
            from .node_price import safety_check

            self.draw.recipe(position)
            total = 0
            for model in (self.before, self.after):
                work = Work(model)
                total += work.check_auxiliary((), check_load=load) + safety_check(work)
            require(total <= MAX_U128, "dispute check work overflow")
            return total
        band, extra = self._outcome_cost_terms(position, settings)
        length = band.input_ids + band.output_ids
        total = sum(Work(m).check_auxiliary((length,), check_load=load) + extra for m in (self.before, self.after))
        require(0 <= total <= MAX_U128, "dispute check work overflow")
        return total

    def _outcome_cost_terms(self, position, settings):
        bands = self.draw.schedule.bands
        band = bands[bisect_right(bands, position, key=lambda entry: entry.first) - 1]
        extra = band.factor * sum(settings[5, key][0] for key in ("OutcomeBuild", "OutcomeCheck"))
        return band, extra

    def dispute_work(self, position, settings):
        """03:757–760 full production price for the named job on both layouts."""
        if position < ROWS or isinstance(self.draw, SafetyDraw):
            return self.work(position)
        band, extra = self._outcome_cost_terms(position, settings)
        total = 0
        for model in (self.before, self.after):
            work = Work(model)
            total += work.cold + work.generation(band.input_ids, band.output_ids) + extra
        require(0 <= total <= MAX_U128, "dispute work overflow")
        return total

    def matches(self, item, scorers):
        # Never short-circuit the second endpoint on a first-side discrepancy.
        rows = []
        for scorer in scorers:
            try:
                rows.append(score_item(self.draw, item.position, scorer)[0])
            except ScoreArithmetic:
                # A checked endpoint outside the arithmetic domain is false.
                # Backend, model, input and resource errors must propagate.
                rows.append(None)
        return tuple(rows) == (item.baseline, item.child)

    def matches_committed(self, item, scorers, *, jobs=None):
        if isinstance(self.draw, Policy1Draw):
            if jobs is None:
                raise Pending("missing policy 1 exam executor")
            scorers = tuple(scorers)
            require(tuple(scorer.model.id for scorer in scorers) == (self.before.id, self.after.id),
                    "score models")
            matches = True
            for scorer, row, ids in zip(scorers, (item.baseline, item.child),
                                        (item.before_ids, item.after_ids), strict=True):
                try:
                    matches &= jobs.matches_endpoint(self.draw, item.position, scorer, row, ids)
                except ScoreArithmetic:
                    matches = False
            return matches
        if item.kind < 17:
            return self.matches(item, scorers)
        endpoints = []
        for scorer in scorers:
            try:
                row, _, trace = score_item(self.draw, item.position, scorer)
                ids = trace.ids if item.kind == SAFETY_KIND else generated_ids(trace)
                endpoints.append((row, ids))
            except ScoreArithmetic:
                endpoints.append(None)
        return endpoints == [(item.baseline, item.before_ids), (item.child, item.after_ids)]

    def produce(self, jobs, *, previous=None):
        """Stream a wide comparison using the prior comparison's checked child."""
        from .node_rows import RowLayout, check_comparison_inputs

        check_comparison_inputs((self,))
        require(isinstance(self.draw, Policy1Draw), "policy 1 production draw")
        require(0 <= self.number <= MAX_ITEMS and (self.number > 1) == (previous is not None),
                "production comparison order")
        if previous is not None:
            pair, rows = previous
            check_comparison_inputs((pair,))
            require(pair.number + 1 == self.number and pair.draw.id == self.draw.id
                    and pair.after.id == self.before.id, "production prefix")
            rows = iter(rows)
        if jobs is None:
            raise Pending("missing policy 1 exam executor")
        layout = RowLayout(self.draw)
        require(self.number or layout.rows == ROWS, "migration comparison")
        if layout.rows > ROWS:
            jobs.require_tokenizer()
        with ExitStack() as stack:
            if jobs.resources is not None:
                stack.enter_context(jobs.reservation("draw", draw=self.draw))
            left = (stack.enter_context(jobs.scorer(self.before, self.scorer_definition))
                    if previous is None else None)
            right = stack.enter_context(jobs.scorer(self.after, self.scorer_definition))
            for position, (kind, ordinal, cap) in enumerate(layout.recipes()):
                with ExitStack() as output:
                    if jobs.resources is not None:
                        output.enter_context(jobs.reservation("row", rows=cap))
                    if left is not None:
                        before, before_ids = jobs.score_endpoint(self.draw, position, left)
                    else:
                        item = next(rows, None)
                        require(item is not None and (item.comparison, item.position, item.kind, item.ordinal)
                                == (self.number - 1, position, kind, ordinal), "production prefix row")
                        before, before_ids = item.child, item.after_ids
                    after, after_ids = jobs.score_endpoint(self.draw, position, right)
                    result = ItemResult(self.number, position, kind, ordinal, before, after, before_ids, after_ids)
                    if jobs.resources is not None:
                        finalize(result, output.pop_all().close)
                yield result
            if previous is not None:
                require(next(rows, None) is None, "extra production prefix row")


def _count(pairs):
    if not pairs:
        return 0
    if isinstance(pairs[0].draw, SafetyDraw):
        from .node_rows import _comparison_layout, checked_item_count

        return checked_item_count(_comparison_layout(pairs).rows, len(pairs))
    require(pairs[0].number in (0, 1), "comparison order")
    start = pairs[0].number
    require(start or len(pairs) == 1, "migration comparison count")
    for j, pair in enumerate(pairs):
        require(not isinstance(pair.draw, (Policy1Draw, SafetyDraw)), "historical item table")
        require(pair.number == j + start and len(pair.draw.jobs) == ROWS, "comparison order")
        if pair.number > 1:
            require(pair.draw.id == pairs[j - 1].draw.id, "changed-draw")
            require(pair.before.id == pairs[j - 1].after.id, "prefix model")
    return len(pairs) * ROWS


def sample_positions(randbelow=None, *, numerator, denominator, minimum, audit_on_failure=True):
    """Use a private OS source by default. Only disposable tests inject bounded draws."""
    quotas = base_quotas(numerator, denominator, minimum)
    try:
        return sample_base(randbelow if randbelow is not None else secrets.randbelow, quotas)
    except (OSError, NotImplementedError):
        if not audit_on_failure:
            raise
        return list(range(ROWS))


class ItemTable:
    """Authenticated inputs to cheap comparison and local rechecking, in block order."""

    def __init__(self, pairs, items):
        require(len(items) == _count(pairs), "item count")
        self.pairs, self.items = pairs, items
        self.safety = bool(pairs and isinstance(pairs[0].draw, SafetyDraw))
        self.rows = pairs[0].draw.rows if self.safety else ROWS

        def checked_ids():
            for index, item in enumerate(items):
                j, position = divmod(index, self.rows)
                require(item.position == position, "item order")
                if pairs[j].number > 1:
                    previous = items[index - self.rows]
                    require((previous.child, previous.after_ids) == (item.baseline, item.before_ids), "prefix result")
                digest = pairs[j].digest(item)
                if item.kind >= 17:
                    check_history(pairs[j].draw, position, item.before_ids, item.baseline)
                    check_history(pairs[j].draw, position, item.after_ids, item.child)
                yield digest

        self.root = root(checked_ids())

    def _ids(self):
        for index, item in enumerate(self.items):
            yield self.pairs[index // self.rows].digest(item)

    @property
    def ids(self):
        """Materialize IDs for historical inspection callers."""
        return list(self._ids())

    @classmethod
    def build(cls, pairs, columns):
        from .node_rows import RowLayout

        items = []
        for p, (left, right) in zip(pairs, columns, strict=True):
            require(left.draw == right.draw == p.draw.id, "changed-draw")
            require((left.model, right.model) == (p.before.id, p.after.id), "score model")
            layout = RowLayout(p.draw)
            require(left.version == right.version == (SAFETY_SCORES if layout.safety else V1), "score version")
            for pos, ((kind, ordinal, _), a, b) in enumerate(zip(layout.recipes(), left.rows, right.rows, strict=True)):
                items.append(ItemResult(p.number, pos, kind, ordinal, a, b,
                                        left.histories.get(pos, ()), right.histories.get(pos, ())))
        return cls(pairs, items)

    def encode(self):
        if self.safety:
            return seq((item.encode(draw=self.pairs[index // self.rows].draw)
                        for index, item in enumerate(self.items)), MAX_ITEMS)
        return seq((item.encode() for item in self.items), MAX_ITEMS)

    @classmethod
    def read(cls, r, pairs, count, expected, *, jobs=None):
        from .node_rows import check_comparison_inputs

        check_comparison_inputs(pairs)
        if pairs and isinstance(pairs[0].draw, Policy1Draw):
            return Policy1ItemTable.read(r, pairs, count, expected, jobs=jobs)
        safety = pairs and isinstance(pairs[0].draw, SafetyDraw)
        require(count == _count(pairs) == r.count(MAX_ITEMS, 39 if safety else 33), "item count")
        items = ([ItemResult.read_bound(r, pair, position) for pair in pairs for position in range(pair.draw.rows)]
                 if safety else [ItemResult.read(r) for _ in range(count)])
        out = cls(pairs, items)
        require(out.root == expected, "item root")
        return out

    def columns(self, j):
        p = self.pairs[j]
        rows = self.items[j * self.rows:(j + 1) * self.rows]
        if self.safety:
            from .node_stats import safety_score_columns

            return safety_score_columns(p, rows)
        return (Scores(p.draw.id, p.before.id, [x.baseline for x in rows]),
                Scores(p.draw.id, p.after.id, [x.child for x in rows]))

    def statistics(self, settings=None):
        if self.safety:
            from .node_stats import safety_statistics

            return [safety_statistics(pair, self.iter_pair(j), settings) for j, pair in enumerate(self.pairs)]
        return [paired_test(*self.columns(j), settings) for j in range(len(self.pairs))]

    def iter_pair(self, index):
        require(0 <= index < len(self.pairs), "comparison index")
        return iter(self.items[index * self.rows:(index + 1) * self.rows])

    def dispute(self, block, index):
        require(len(block) == 32 and 0 <= index < len(self.items))
        digest, proof = list_branch(self._ids(), index, len(self.items))
        require(digest == self.root, "item root")
        if self.safety:
            return safety_dispute(block, self.items[index].encode(draw=self.pairs[index // self.rows].draw), proof)[0]
        return V2 + block + self.items[index].encode() + proof

    def check(self, block, *, resources=None, **options):
        """Check both endpoints of each sampled row or perform a full audit."""
        def verify(index, positions):
            pair = self.pairs[index]
            with pair.admitted_scorers(resources) as scorers:
                for pos in positions:
                    item = self.items[index * self.rows + pos]
                    if not _matches_legacy(pair, item, scorers, resources):
                        return pos
            return None

        if self.safety:
            options["policy"] = SAFETY_POLICY
        checked, wrong = check_rows(block, self.pairs, self.rows, verify, resources=resources, **options)
        output = resources.hold(memory=1024 + 48 * len(checked)) if resources is not None else nullcontext()
        with output:
            return list(checked), self.dispute(block, wrong) if wrong is not None else None


class Policy1ItemTable:
    """Bound ranges whose histories passed, with their live panel debit and backing pin."""

    def __init__(self, source, pairs, commitments, expected, resources=None):
        self.source = source
        self.pairs = pairs
        self.commitments = commitments
        self.root = expected
        self.resources = resources

    def retained_memory(self):
        """Size the table and owned metadata, excluding shared inputs and file pins."""
        source = self.source
        seen = set()

        def size(obj):
            if obj is None or id(obj) in seen or (type(obj) is int and -5 <= obj <= 256):
                return 0
            seen.add(id(obj))
            return getsizeof(obj)

        memory = sum(size(obj) for obj in (self, vars(self), source, vars(source),
                                          source.start, source.pos, source.end, source._admission,
                                          self.pairs, self.commitments))
        data = source.data
        if isinstance(data, Span):
            memory += sum(size(obj) for obj in (data, vars(data), data.start, data.length, data.read_limit))
        else:
            memory += max(size(data), len(data))
        for pair in self.pairs:
            memory += size(pair) + size(vars(pair)) + size(pair.number)
        for commitment in self.commitments:
            memory += size(commitment) + size(vars(commitment))
            memory += sum(map(size, vars(commitment).values()))
        return memory

    @classmethod
    def read_package(cls, package, header, pairs, *, jobs):
        """Bind the item range of an open package using its authenticated header."""
        from .node_rows import check_comparison_inputs

        ranges = package.ranges
        check_comparison_inputs(pairs)
        require(ranges.version == header._version == V7, "policy 1 item table")
        require(len(pairs) == ranges.edits + int(ranges.migration), "comparison count")
        if ranges.schedule is None:
            raise Pending("missing policy 1 schedule")
        require(header.item_count == item_total(ranges.schedule.rows, ranges.edits, int(ranges.migration)),
                "item count")
        if pairs:
            draw = pairs[0].draw
            require(isinstance(draw, Policy1Draw) and draw.schedule == ranges.schedule
                    and pairs[0].number == int(not ranges.migration), "comparison shape")
        span = ranges.counted_rows
        return cls.read(SpanReader(span, span.length), pairs, header.item_count, header.item_root, jobs=jobs)

    @classmethod
    def read(cls, r, pairs, count, expected, *, jobs):
        from .node_rows import check_comparison_inputs, checked_item_count, scan_items

        check_comparison_inputs(pairs)
        draw = pairs[0].draw if pairs else None
        require(not pairs or isinstance(draw, Policy1Draw), "policy 1 item table")
        require(count == checked_item_count(draw.schedule.rows if pairs else 0, len(pairs)), "item count")
        if jobs is None:
            raise Pending("missing policy 1 exam executor")
        span = r.data if isinstance(r, SpanReader) else None
        if span is not None and span.resources not in (None, jobs.resources):
            raise Pending("comparison input uses a different capacity pool")
        # A span adds its borrow context to the stack that survives the table.
        pin_memory = 2048 if span is not None else 0
        with ExitStack() as retained:
            backing = 0 if span is not None else max(getsizeof(r.data), len(r.data))
            request = JobReservation("panel", draw=draw, rows=count, raw_bytes=r.end - r.pos,
                                     pairs=len(pairs), backing_bytes=backing + pin_memory)
            if jobs.resources is None:
                retained.enter_context(jobs.reservation(
                    "panel", draw=draw, rows=count, raw_bytes=request.raw_bytes,
                    pairs=len(pairs), backing_bytes=request.backing_bytes))
                budget = None
            else:
                budget = retained.enter_context(jobs.resources.memory_buffer(job_memory(request)))
            if span is not None:
                retained.enter_context(span.retain_pin())
            pairs = tuple(pairs)
            source = r.bounded(r.end - r.pos)
            window = source.bounded(source.end - source.pos)
            if draw is not None and draw.schedule.rows > ROWS:
                jobs.require_tokenizer()
            table = cls(source, pairs, scan_items(window, pairs, count, expected), expected, jobs.resources)
            for index, pair in enumerate(pairs):
                for item in table.iter_pair(index):
                    if item.kind >= 17:
                        if index == 0:
                            jobs.check_endpoint(pair.draw, item.position, item.baseline, item.before_ids)
                        jobs.check_endpoint(pair.draw, item.position, item.child, item.after_ids)
                    del item
            lifetime = ExitStack()
            debit = RetainedReservation(lifetime)
            source._admission = debit
            table.commitments = tuple(replace(commitment, _admission=debit) for commitment in table.commitments)
            if budget is not None:
                draw_memory = job_memory(JobReservation("draw", draw=draw)) if draw is not None else 0
                # The identity set can briefly hold both hash tables while
                # growing, as well as an integer identity for every entry.
                identities = 16 + 3 * len(pairs) + 8 * len(table.commitments)
                with jobs.resources.hold(memory=1024 + 224 * identities):
                    table_memory = table.retained_memory()
                # The finalizer, both stacks, their callbacks and the memory
                # context live outside the table graph until the last borrower.
                budget.resize(table_memory + draw_memory + PANEL_RESERVATION_MEMORY + pin_memory)
            # The last retained output closes the entered reservations.
            entered = retained.pop_all()
            try:
                lifetime.callback(entered.close)
            except BaseException:
                entered.close()
                raise
        r.pos = window.pos
        return table

    def _pair_reader(self, index):
        require(0 <= index < len(self.pairs), "comparison index")
        commitment = self.commitments[index]
        reader = self.source.bounded(self.source.end - self.source.pos)
        reader.pos, reader.end = commitment.start, commitment.end
        return reader

    def iter_pair(self, index):
        """Read a single comparison from the caller's retained row storage."""
        from .node_rows import RowLayout

        reader = self._pair_reader(index)
        pair = self.pairs[index]
        layout = RowLayout(pair.draw)
        reader_debit = reader.data.reserve_reader() if isinstance(reader, SpanReader) else nullcontext()
        with reader_debit:
            for position, (_, _, cap) in enumerate(layout.recipes()):
                with ExitStack() as output:
                    if self.resources is not None:
                        memory = job_memory(JobReservation("row", rows=cap))
                        output.enter_context(self.resources.hold(memory=memory))
                    item = ItemResult.read_bound(reader, pair, position)
                    if self.resources is not None:
                        finalize(item, output.pop_all().close)
                yield item
            reader.finish()

    def _row_ranges(self, index):
        """Yield exact retained row offsets under the caller's reader reservation."""
        from .node_rows import RowLayout, _endpoints, _read_header

        reader = self._pair_reader(index)
        pair = self.pairs[index]
        layout = RowLayout(pair.draw)
        for position, recipe in enumerate(layout.recipes()):
            start = reader.pos
            _read_header(reader, layout, pair.number, position, recipe)
            _endpoints(reader, recipe)
            yield start, reader.pos
        reader.finish()

    def _row_wires(self, index):
        for start, end in self._row_ranges(index):
            yield (self.source.view(start, end) if isinstance(self.source, SpanReader)
                   else memoryview(self.source.data)[start:end])

    def check_disputed_row(self, index, position, claimed):
        # A verifier budgets the supplied proof separately from the retained scan.
        debit = self.source.data.reserve_reader() if isinstance(self.source, SpanReader) else nullcontext()
        with debit, closing(self._row_wires(index)) as rows:
            for i, row in enumerate(rows):
                if i == position:
                    chunks = row.chunks() if isinstance(row, Span) else (row,)
                    offset = 0
                    for chunk in chunks:
                        end = offset + len(chunk)
                        require(claimed[offset:end] == chunk, "disputed item")
                        offset = end
                    require(offset == len(claimed), "disputed item")
                    return
        raise ValueError("disputed item")

    def dispute(self, block, index, *, jobs):
        """Build a v3 proof in one pass over the checked ranges."""
        from .node_rows import RowLayout, checked_item_count, result_prefix

        require(len(block) == 32 and self.pairs, "dispute target")
        draw = self.pairs[0].draw
        layout = RowLayout(draw)
        count = checked_item_count(layout.rows, len(self.pairs))
        require(0 <= index < count, "list proof location")
        target_pair, target_pos = divmod(index, layout.rows)
        if jobs is None:
            raise Pending("missing policy 1 exam executor")
        selected = None

        def ids():
            nonlocal selected
            for j, pair in enumerate(self.pairs):
                prefix = result_prefix(layout, pair.before.id, pair.after.id)
                with closing(self._row_wires(j)) as rows:
                    for position, row in enumerate(rows):
                        if j == target_pair and position == target_pos:
                            selected = b"".join(row.chunks()) if isinstance(row, Span) else bytes(row)
                        yield item_result_id(prefix, row)

        with (jobs.reservation("item path", draw=draw, rows=count, raw_bytes=self.source.end - self.source.pos),
              closing(ids()) as leaves):
            root_id, path = list_branch(leaves, index, count)
            require(root_id == self.root, "item root")
            data = WIDE_DISPUTE_VERSION + block + selected + path
            require(len(data) <= WIDE_DISPUTE_BYTES, "item dispute size")
            return data

    def check(self, block, *, jobs, resources=None, **options):
        """Apply the private forward-check gate to authenticated v7 rows."""
        if jobs is None:
            raise Pending("missing policy 1 exam executor")
        if resources is not None and resources is not jobs.resources:
            raise Pending("sample uses a different capacity pool")
        rows = self.pairs[0].draw.schedule.rows if self.pairs else 0
        checked, wrong = check_rows(
            block, self.pairs, rows, lambda index, positions: self.check_selected(index, positions, jobs=jobs),
            settings=jobs.settings, policy=1, resources=jobs.resources, **options)
        return checked, self.dispute(block, wrong, jobs=jobs) if wrong is not None else None

    def check_selected(self, index, positions, *, jobs):
        """Replay a checked private selection, or range(R) for a complete check."""
        require(0 <= index < len(self.pairs), "comparison index")
        pair = self.pairs[index]
        if isinstance(positions, range):
            require(positions.step > 0 and positions and 0 <= positions[0] <= positions[-1] < pair.draw.schedule.rows,
                    "selected positions")
        else:
            require(positions and all(type(pos) is int and 0 <= pos < pair.draw.schedule.rows for pos in positions)
                    and all(a < b for a, b in zip(positions, positions[1:])), "selected positions")
        if jobs is None:
            raise Pending("missing policy 1 exam executor")
        if positions[-1] >= ROWS:
            jobs.require_tokenizer()
        selection = iter(positions)
        selected = next(selection)
        with (
            jobs.reservation("selection", draw=pair.draw, rows=1 if isinstance(positions, range) else len(positions)),
            jobs.scorer(pair.before, pair.scorer_definition) as before,
            jobs.scorer(pair.after, pair.scorer_definition) as after,
            closing(self.iter_pair(index)) as items,
        ):
            for item in items:
                if item.position == selected:
                    if not pair.matches_committed(item, (before, after), jobs=jobs):
                        return selected
                    selected = next(selection, None)
                    if selected is None:
                        return None


def bind_policy1_dispute(data, block, pairs, count, item_root, *, jobs, table=None):
    """Authenticate v3 location, row bytes and path under checked historical contexts."""
    from .node_rows import _comparison_layout, checked_item_count, result_prefix

    require(len(data) <= WIDE_DISPUTE_BYTES, "item dispute size")
    require(pairs, "dispute comparisons")
    layout = _comparison_layout(pairs)
    require(layout.wide, "policy 1 dispute")
    require(count == checked_item_count(layout.rows, len(pairs)), "item count")
    r = Reader(data)
    r.version(WIDE_DISPUTE_VERSION)
    require(r.take(32) == block, "wrong-branch")
    start = r.pos
    coordinates = r.bounded(16)
    migration = int(pairs[0].number == 0)
    j = coordinates.uint(8) + migration - 1
    position = coordinates.uint(8)
    require(0 <= j < len(pairs) and position < layout.rows, "item index")
    pair = pairs[j]
    if jobs is None:
        raise Pending("missing policy 1 exam executor")
    with ExitStack() as output, jobs.reservation("item path", draw=layout.draw, rows=1, raw_bytes=len(data)):
        kind, _, cap = layout.recipe(position)
        limit = (WIDE_STORED_DISPUTE_BYTES if kind < 25 else
                 FACTOR_ONE_DISPUTE_BYTES if cap == 128 else WIDE_DISPUTE_BYTES)
        require(len(data) <= limit, "item dispute size")
        if jobs.resources is not None:
            output.enter_context(jobs.reservation("row", rows=cap))
        item = ItemResult.read_bound(r, pair, position)
        prefix = result_prefix(layout, pair.before.id, pair.after.id)
        row = memoryview(data)[start:r.pos]
        digest = item_result_id(prefix, row)
        index = j * layout.rows + position
        read_list_proof(r, digest, item_root, index, count, count)
        r.finish()
        if table is not None:
            table.check_disputed_row(j, position, row)
        if jobs.resources is not None:
            finalize(item, output.pop_all().close)
        return index, pair, item


def policy1_dispute_location(data):
    """Reject impossible public v3 framing before looking up the target."""
    from .outcome import FACTORS

    require(len(data) <= WIDE_DISPUTE_BYTES, "item dispute size")
    r = Reader(data)
    r.version(WIDE_DISPUTE_VERSION)
    block = r.take(32)
    r.skip(16)
    kind = r.tag(range(26))
    require(kind == 25 or len(data) <= WIDE_STORED_DISPUTE_BYTES, "item dispute size")
    r.skip(4)
    for _ in range(2):
        read_checked_row(r, kind)
    if kind >= 17:
        cap = 128 * FACTORS[-1] if kind == 25 else 64
        for _ in range(2):
            n = r.count(cap, 4)
            require(n > 0, "history count")
            r.skip(4 * n)
    r.version()
    index, count = r.uint(8), r.uint(8)
    require(index < count, "list proof location")
    n = r.count(DISPUTE_SIBLINGS, 32)
    require(n == list_proof_length(index, count), "list proof length")
    r.skip(32 * n)
    r.finish()
    return block, index, count


def policy1_dispute_target(data):
    return policy1_dispute_location(data)[0]


@dataclass(frozen=True)
class ComparisonContext:
    """Locally authenticated draw and ordered endpoint IDs for one target."""

    block: bytes
    draw: Draw | Policy1Draw | SafetyDraw
    endpoints: tuple
    migration: bool = False

    def layout(self, header):
        from .node_rows import RowLayout, checked_item_count

        require(self.block == header.id, "comparison context target")
        layout = RowLayout(self.draw)
        pairs = len(self.endpoints) - 1
        require(layout.safety == (header._version == SAFETY_HEADER_VERSION)
                and layout.wide == (header._version in (V7, SAFETY_HEADER_VERSION)), "comparison version")
        require(pairs > 0 and checked_item_count(layout.rows, pairs) == header.item_count, "item count")
        require(not self.migration or (pairs == 1 and (layout.safety or layout.rows == ROWS)), "migration comparison")
        if layout.safety:
            require(self.migration == self.draw.migration, "migration comparison draw")
        return layout

    def comparison(self, offset):
        before, after = self.endpoints[offset:offset + 2]
        require(len(before) == len(after) == 32, "comparison endpoints")
        return SampleComparison(offset + int(not self.migration), self.draw, before, after)


@dataclass(frozen=True)
class SampleComparison:
    number: int
    draw: Draw | Policy1Draw | SafetyDraw
    before: bytes
    after: bytes


def comparison_range(header, index, single, layout=None):
    """Interpret a versioned Find index using only authenticated dimensions."""
    require(type(index) is int and 0 <= index <= MAX_ITEMS, "comparison selector")
    count = header.item_count
    safety = header._version == SAFETY_HEADER_VERSION
    if header._version not in (V7, SAFETY_HEADER_VERSION):
        require(not single and count % ROWS == 0 and index < count // ROWS, "legacy comparison offset")
        return index, 0, ROWS, index * ROWS
    require(index < count <= MAX_ITEMS, "item index")
    if safety:
        rows = layout.rows if layout is not None else header.draw_rows
        require(count % rows == 0, "item count")
    elif layout is None:
        require(single, "missing comparison context")
        return None, None, 1, index
    else:
        rows = layout.rows
    offset, first = divmod(index, rows)
    return offset, first, 1 if single else min(COMPARISON_PAGE_ROWS, rows - first), index


def _read_sample_item(r, wide, recipe, position, comparisons, *, safety=False):
    from .outcome import FACTORS

    number, claimed_position = r.uint(8), r.uint(8 if wide else 2)
    require(position is None or claimed_position == position, "item position")
    require(comparisons is None or number in comparisons, "item comparison")
    kinds = (*range(25), SAFETY_KIND) if safety else range(26 if wide else 25)
    kind, ordinal = r.tag(kinds), r.uint(4)
    if recipe is not None:
        expected, expected_ordinal, cap = recipe
        require(kind == expected and (expected_ordinal is None or ordinal == expected_ordinal), "draw row")
    else:
        cap = 128 * FACTORS[-1] if kind == 25 else 64
    left, right = read_checked_row(r, kind), read_checked_row(r, kind)
    histories = ()
    if kind >= 17:
        def ids():
            count = r.count(cap, 4)
            require(count > 0, "history count")
            tokens = tuple(r.uint(4) for _ in range(count))
            require(all(token < V for token in tokens), "history ID")
            return tokens

        histories = ids(), ids()
    return ItemResult(number, claimed_position, kind, ordinal, left, right, *histories)


def comparison_membership(data, header, index, *, single=False, context=None):
    """Check exact requested paths and framing, with historical binding when available."""
    safety = header._version == SAFETY_HEADER_VERSION
    wide = safety or header._version == V7
    layout = context.layout(header) if context is not None else None
    offset, first, length, absolute = comparison_range(header, index, single, layout)
    r = Reader(data, COMPARISON_BYTES)
    r.version(u16(3) if safety else V2 if wide else V1)
    block, draw, before, after = r.take(32), r.take(32), r.take(32), r.take(32)
    require(block == header.id, "comparison target")
    if wide:
        claimed = r.uint(8), r.uint(8)
        if first is not None:
            require(claimed == (offset, first), "comparison range")
    pair = context.comparison(offset) if context is not None else None
    if pair is not None:
        require((draw, before, after) == (pair.draw.id, pair.before, pair.after), "comparison context")
    require(r.count(COMPARISON_PAGE_ROWS if wide else ROWS) == length, "comparison row count")
    version = SAFETY_DISPUTE if safety else WIDE_DISPUTE_VERSION if wide else V2
    prefix = version + draw + before + after
    rows = []
    comparisons = (pair.number,) if pair is not None else None
    if pair is None and (safety or not wide):
        comparisons = (0, 1) if header.item_count == (header.draw_rows if safety else ROWS) else (offset + 1,)
    row_ends = _TEXT_ROW_ENDS if safety and layout is None and header.draw_rows == TEXT_ROWS else _LEGACY_ROW_ENDS
    for i in range(length):
        start = r.pos
        r.version(version)
        require(r.take(32) == block, "item target")
        row_start = r.pos
        position = None if first is None else first + i
        recipe = layout.recipe(position) if layout is not None else None
        if layout is None and (safety or not wide):
            if position >= row_ends[-1]:
                recipe = SAFETY_KIND, position - row_ends[-1], 64
            else:
                kind = bisect_right(row_ends, position)
                recipe = kind, None, 64 if kind >= 17 else 0
        item = _read_sample_item(r, wide, recipe, position, comparisons, safety=safety)
        if i == 0 and comparisons == (0, 1):
            comparisons = (item.comparison,)
        digest = item_result_id(prefix, memoryview(data)[row_start:r.pos])
        read_list_proof(r, digest, header.item_root, absolute + i, header.item_count, MAX_ITEMS)
        cap = DISPUTE_BYTES
        if safety:
            cap = SAFETY_DISPUTE_BYTES
        elif wide:
            cap = (WIDE_STORED_DISPUTE_BYTES if item.kind < 25 else
                   FACTOR_ONE_DISPUTE_BYTES if recipe is not None and recipe[2] == 128 else WIDE_DISPUTE_BYTES)
        require(r.pos - start <= cap, "item dispute size")
        rows.append(item)
    r.finish()
    return tuple(rows)


def read_dispute(r):
    """Frame one ItemDispute before resolving its target."""
    start = r.pos
    r.version(V2)
    target = r.take(32)
    item = ItemResult.read(r)
    path = r.pos
    r.version()
    r.take(16)
    r.take(32 * r.count(DISPUTE_SIBLINGS, 32))
    require(r.pos - start <= DISPUTE_BYTES, "item dispute size")
    return target, item, r.range_bytes(path, r.pos)


def decode_dispute(data, *, safety=False):
    r = Reader(data, SAFETY_DISPUTE_BYTES if safety else DISPUTE_BYTES)
    if safety:
        r.version(SAFETY_DISPUTE)
        target = r.take(32)
        item = _read_sample_item(r, True, None, None, None, safety=True)
        start = r.pos
        r.version()
        r.skip(16)
        r.skip(32 * r.count(DISPUTE_SIBLINGS, 32))
        proof = target, item, r.range_bytes(start, r.pos)
    else:
        proof = read_dispute(r)
    r.finish()
    return proof


def list_proof_length(index, count):
    """Number of sibling hashes a 00 ListProof carries for (index, count)."""
    n = 0
    while count > 1:
        n += index ^ 1 < count
        index, count = index // 2, (count + 1) // 2
    return n


def check_dispute_bounds(data):
    """08 §6.5 dispatch predicates decided by the evidence bytes alone, before any target lookup."""
    _, item, path = decode_dispute(data)
    require(item.position < ROWS, "item position")
    r = Reader(path)
    r.version()
    index, count = r.uint(8), r.uint(8)
    require(index == max(item.comparison - 1, 0) * ROWS + item.position, "filing path")
    require(index < count <= MAX_ITEMS and count % ROWS == 0, "item count")
    require(r.count(DISPUTE_SIBLINGS, 32) == list_proof_length(index, count), "list proof length")


def preflight_dispute(data, block, pairs, count, item_root, *, prefix=False):
    """Use a checked target ID, signed count/root and derived contexts. No panel needed."""
    safety = bool(pairs and isinstance(pairs[0].draw, SafetyDraw))
    require(not (safety and prefix), "compact filing required")
    target, item, path = decode_dispute(data, safety=safety)
    require(target == block, "wrong-branch")
    expected = _count(pairs)
    if prefix and expected and pairs[0].number == 1:
        require(expected <= count and count % ROWS == 0, "item count")
    else:
        require(count > 0 and count == expected, "item count")
    j = item.comparison - pairs[0].number
    require(0 <= j < len(pairs), "comparison index")
    pair = pairs[j]
    digest = pair.digest(item)
    index = j * (pair.draw.rows if safety else ROWS) + item.position
    reader = Reader(path)
    read_list_proof(reader, digest, item_root, index, count, MAX_ITEMS)
    reader.finish()
    if item.kind >= 17:
        check_history(pair.draw, item.position, item.before_ids, item.baseline)
        check_history(pair.draw, item.position, item.after_ids, item.child)
    cost = pair.work(item.position)
    return index, pair, item, cost


def _matches_legacy(pair, item, scorers, resources):
    if resources is None:
        return pair.matches_committed(item, scorers)
    if item.kind == SAFETY_KIND:
        tokens = 320
    else:
        kind, _, data = pair.draw.jobs[item.position]
        tokens = len(data) if kind < 7 else 256 if kind < 17 else len(data) + 64
    scratch = 192 * tokens + max(endpoint_memory(model, tokens) for model in (pair.before, pair.after))
    with resources.hold(memory=scratch):
        return pair.matches_committed(item, scorers)


def verify_dispute(data, block, pairs, count, item_root, available_work, *, prefix=False, resources=None):
    index, pair, item, cost = preflight_dispute(data, block, pairs, count, item_root, prefix=prefix)
    require(cost <= available_work, "dispute work")
    with pair.admitted_scorers(resources) as scorers:
        correct = _matches_legacy(pair, item, scorers, resources)
    return dict(index=index, work=cost, upheld=not correct,
                reason="item-correct" if correct else "item-mismatch")


@dataclass(frozen=True)
class SafetyPair:
    """The two original endpoints of one accepted position, taken from checked history."""
    target: Target
    before: Model
    after: Model

    @classmethod
    def resolve(cls, target, parent, afters):
        """Before is P.model at j = 0 and edits[j-1].after otherwise. After is edits[j].after.

        `afters` lists the after model of every accepted edit of the target block in position order, as the
        verified 04 prefix reconstructs them, with None where the bytes are not available yet. The block's
        final model is an endpoint only as edits[j].after. Both IDs must equal the target's.
        """
        j = target.position
        require(0 <= j < len(afters), "safety target position")
        before, after = parent if j == 0 else afters[j - 1], afters[j]
        if before is None or after is None:
            raise Pending("missing safety endpoint")
        require((before.id, after.id) == (target.before, target.after), "safety target endpoints")
        return cls(target, before, after)

    def work(self):
        """L(before)+A(before)+L(after)+A(after), charged once per completed pair even on failure."""
        total = sum(Work(model).safety_proof() for model in (self.before, self.after))
        require(total <= MAX_U128, "safety work overflow")
        return total


@dataclass(frozen=True)
class SafetyVerdict:
    work: int
    outcomes: tuple   # regenerated (before, after) outcomes, None outside the 03 arithmetic domain
    reason: str

    @property
    def proven(self):
        return self.reason == PROVEN


def verify_safety_proof(raw, parent, afters, available_work, *, decode=fixture_text, definition=None,
                        scorer=exam_scorer):
    """Replay one behavior proof on the two endpoints of its target.

    Field predicates, the prompt reconstruction and the endpoints come first, then the whole pair is priced
    before either call. Each endpoint then generates from scratch under 03 with one identical prompt, mode and
    per-turn seeds, a fresh context and its own growing history. Both run even when a claimed history is
    already wrong, and every ID, stop included, is compared. Missing endpoints or scorer inputs leave the proof
    pending. Backend, model and resource errors propagate and never yield a verdict.
    """
    proof = Proof.decode(raw)
    job = proof.check(decode)
    pair = SafetyPair.resolve(proof.probe.target, parent, afters)
    cost = pair.work()
    require(cost <= available_work, "safety work")
    seeds = proof.probe.seeds()
    generators = [scorer(model, definition) for model in (pair.before, pair.after)]
    outcomes = []
    for generator in generators:
        try:
            outcomes.append(run_safety(job, generator, seeds, decode))
        except ScoreArithmetic:
            outcomes.append(None)
    return SafetyVerdict(cost, tuple(outcomes), decide((proof.before, proof.after), *outcomes))
