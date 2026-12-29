"""Job execution on isolated Draw 2 histories and real integer scorers."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import replace
from functools import cache
from gc import collect, get_referents
from io import BytesIO
from json import loads
from mmap import ACCESS_READ, mmap
from os import environ
from pathlib import Path
import sys
from tempfile import TemporaryFile, gettempdir
from threading import Event
import tracemalloc
from unittest import SkipTest, TestCase
from unittest.mock import patch

from reference.py.nacre_ref.catalog import View
from reference.py.nacre_ref.consensus import Pending
from reference.py.nacre_ref.families import generate, history
from reference.py.nacre_ref.families.api import Counter as Meter, InputSink, InvalidCommitment, InvalidRules
from reference.py.nacre_ref.families.stream import open_streams
from reference.py.nacre_ref.families.test_integration import _answer
from reference.py.nacre_ref.exam import Draw, Policy1Draw, check_history, evaluate
from reference.py.nacre_ref.model import EMBED, HEAD, NORM, PRODUCTION, TINY, V, Model
from reference.py.nacre_ref.nbe import H, Reader, SpanReader, varint
from reference.py.nacre_ref.node_jobs import PANEL_RESERVATION_MEMORY, JobExecution, JobReservation, job_memory
from reference.py.nacre_ref.node_stream import Reservations, Resources, retain
from reference.py.nacre_ref.outcome import BASE_ROWS, FrozenPlan, Plan
from reference.py.nacre_ref.parameters import table
from reference.py.nacre_ref.scorer import F, SCORER, Production, ScoreArithmetic, Tiny
from reference.py.nacre_ref.staging import settings
from reference.py.nacre_ref.verification import Comparison, ItemTable, Policy1ItemTable
from reference.py.tests import test_node_pool_draw as draw_vectors
from reference.py.tests.test_node_row_wire import direct_root, item_bytes, item_id
from reference.py.tests.test_edits import NEG_HALF, UNIT, words_model

SEED = bytes(range(32))
CLOSE, OPEN, STOP = 154842, 154841, 154820
SETTINGS = settings(table(active=True))


@cache
def tokenizer():
    directory = Path(environ.get("NACRE_TEXT_TOKENIZER_DIR", ".local/inputs/tokenizer"))
    path = Path(environ.get("NACRE_TOKENIZER_JSON", directory / "tokenizer.json"))
    if not path.is_file():
        raise SkipTest("locally pinned tokenizer is unavailable")
    return path.read_bytes()


def admitted(_request):
    return nullcontext()


def measure_retained_panel(panel):
    """Measure the reachable allocation, excluding shared model and draw inputs."""
    seen = {id(panel.root), id(panel.resources), id(None)}
    for pair in panel.pairs:
        seen.update(id(obj) for obj in (pair.draw, pair.before, pair.after, pair.scorer_definition))
    pending = [panel]
    size = 0
    while pending:
        obj = pending.pop()
        if id(obj) in seen or isinstance(obj, type) or (type(obj) is int and -5 <= obj <= 256):
            continue
        seen.add(id(obj))
        size += sys.getsizeof(obj)
        if isinstance(obj, dict):
            pending.extend(obj.values())
        elif hasattr(obj, "__dict__"):
            pending.append(vars(obj))
        else:
            pending.extend(get_referents(obj))
    return size


def encode_panel(pairs, columns):
    count = sum(map(len, columns))
    payload = bytearray(varint(count))
    digests = []
    for pair, items in zip(pairs, columns, strict=True):
        for item in items:
            row = item_bytes(item, wide=True)
            payload.extend(row)
            digests.append(item_id(pair, row, wide=True))
    return bytes(payload), count, direct_root(digests)


def transitions(ids, *, tied=None):
    edges = list(zip((OPEN, *ids), ids))
    if len({source for source, _ in edges}) != len(ids):
        raise AssertionError("test model requires distinct prefixes' last IDs")
    writes = []
    for axis, (source, target) in enumerate(edges):
        writes += [(EMBED, (source, axis), UNIT), (NORM, (axis,), UNIT),
                   (HEAD, (target, axis), UNIT)]
    if tied is not None:
        writes.append((HEAD, (tied, 0), UNIT))
    return words_model(TINY, writes)


class JobExecutionTests(TestCase):
    @classmethod
    def setUpClass(cls):
        draw_vectors.CatalogAndDraw.setUpClass()
        cls.before = Model()

    def test_live_panel_allocation_and_planner_boundaries(self):
        class MeteredPool(Reservations):
            peak = 0

            def _acquire(self, amounts):
                super()._acquire(amounts)
                self.peak = max(self.peak, self._used[0])

        available = 16 << 20
        pool = MeteredPool(lambda: Resources(memory=available, disk=1 << 20, files=2), gettempdir())
        empty = direct_root(())
        with JobExecution.for_test(SETTINGS, resources=pool) as jobs:
            def read():
                return Policy1ItemTable.read(Reader(b"\0"), (), 0, empty, jobs=jobs)

            for _ in range(50):
                read()
            one = read()
            first, final = pool.peak, pool._used[0]
            last_reader = one.source
            del one
            self.assertEqual(pool._used[0], final)
            del last_reader
            self.assertEqual(pool._used, [0, 0, 0])
            for count in (1, 8, 32, 128):
                with self.subTest(panels=count):
                    panels = [None] * count
                    collect()
                    tracemalloc.start()
                    try:
                        for i in range(count):
                            panels[i] = read()
                        collect()
                        live = tracemalloc.get_traced_memory()[0]
                        charged = pool._used[0]
                        panels[:] = [None] * count
                        collect()
                        released = live - tracemalloc.get_traced_memory()[0]
                    finally:
                        tracemalloc.stop()
                    self.assertGreater(released, 0)
                    self.assertGreaterEqual(charged, released)
                    self.assertEqual(pool._used, [0, 0, 0])
            for count in (1, 8):
                boundary = first + (count - 1) * final
                for delta in (-1, 0, 1):
                    with self.subTest(panels=count, grant=boundary + delta):
                        available = boundary + delta
                        panels = [read() for _ in range(count - 1)]
                        if delta < 0:
                            with self.assertRaisesRegex(Pending, "local memory capacity"):
                                read()
                        else:
                            panels.append(read())
                        self.assertEqual(pool._used[0], final * len(panels))
                        panels.clear()
                        self.assertEqual(pool._used, [0, 0, 0])
            available = 16 << 20
            with retain(BytesIO(b"\0"), 1, "block-body", H("block-body", b"\0"), pool) as span:
                backing = pool._used[0]
                panel = Policy1ItemTable.read(SpanReader(span, 1), (), 0, empty, jobs=jobs)
                self.assertGreater(pool._used[0] - backing, final)
                last_reader = panel.source
                del panel
            self.assertEqual(pool._used[2], 1)
            self.assertEqual(last_reader.data[:1], b"\0")
            del last_reader
            self.assertEqual(pool._used, [0, 0, 0])

    def draw(self, families, *, scale=1, level=0):
        source = draw_vectors.CatalogAndDraw
        registry = draw_vectors.roster(families)
        raw = draw_vectors.pool3(source.old_raw, registry)
        pool = H("exam-pool", raw)
        objects = {**source.objects, (30, pool): raw}
        base = source.load(pool, objects, registry=registry)
        plan = Plan(scale, tuple(level if index in families else 0 for index in range(32)))
        return Policy1Draw.from_view(SEED, View(base), FrozenPlan(registry, plan))

    def test_complete_panel_and_private_comparisons(self):
        draw = self.draw((10,))
        asset = tokenizer()
        available = 2 << 30
        planner = Reservations(lambda: Resources(memory=available), gettempdir())
        tokenizer_memory = job_memory(JobReservation("tokenizer", raw_bytes=len(asset)))
        draw_memory = job_memory(JobReservation("draw", draw=draw))

        with JobExecution.for_test(SETTINGS, tokenizer=asset, resources=planner) as jobs:
            job = jobs.generated_job(draw, BASE_ROWS)
            correct = _answer(job)
            actual = (0, *correct)
            alternative = (1, *correct)
            child = transitions(actual, tied=1)
            first = Comparison(1, draw, self.before, child, SCORER)
            second = Comparison(2, draw, child, self.before, SCORER)
            pairs = first, second
            with patch.object(jobs, "score_endpoint", wraps=jobs.score_endpoint) as score:
                left = list(first.produce(jobs))
                right = list(second.produce(jobs, previous=(first, left)))
            self.assertEqual(Counter(call.args[1] for call in score.call_args_list),
                             dict.fromkeys(range(draw.schedule.rows), 3))
            self.assertEqual((left[BASE_ROWS].baseline, left[BASE_ROWS].child), ((0, []), (F, [])))
            self.assertEqual(left[BASE_ROWS].after_ids, actual)
            self.assertEqual(right[BASE_ROWS].before_ids, actual)
            resident = planner._used[0]

            def read(columns):
                raw, count, root = encode_panel(pairs, columns)
                reader = Reader(raw, len(raw))
                result = ItemTable.read(reader, pairs, count, root, jobs=jobs)
                reader.finish()
                return result

            with patch.object(jobs, "check_endpoint", wraps=jobs.check_endpoint) as cheap:
                clean = read((left, right))
            self.assertEqual(Counter(call.args[1] for call in cheap.call_args_list),
                             dict.fromkeys(range(1512, draw.schedule.rows), 3))
            self.assertEqual(clean.commitments[0].after_scores, clean.commitments[1].before_scores)

            with patch.object(history, "replay", wraps=history.replay) as forward:
                self.assertIsNone(clean.check_selected(0, (BASE_ROWS,), jobs=jobs))
                self.assertIsNone(clean.check_selected(1, (BASE_ROWS,), jobs=jobs))
                self.assertEqual(
                    [call.kwargs["check_counters"].snapshot()[Meter.OUTPUT_IDS] for call in forward.call_args_list],
                    [128, len(actual), len(actual), 128],
                )
            self.assertIsNone(clean.check_selected(0, (0, 1, BASE_ROWS, BASE_ROWS + 1,
                                                       draw.schedule.rows - 1), jobs=jobs))
            for selection in ((), (-1,), (False,), (draw.schedule.rows,), (BASE_ROWS, BASE_ROWS)):
                with patch.object(jobs, "scorer", wraps=jobs.scorer) as load:
                    with self.assertRaisesRegex(ValueError, "selected positions"):
                        clean.check_selected(0, selection, jobs=jobs)
                    load.assert_not_called()

            different_left, different_right = left[:], right[:]
            different_left[BASE_ROWS] = replace(left[BASE_ROWS], after_ids=alternative)
            different_right[BASE_ROWS] = replace(right[BASE_ROWS], before_ids=alternative)
            changed = read((different_left, different_right))
            with patch.object(history, "replay", wraps=history.replay) as forward:
                self.assertEqual(changed.check_selected(0, (BASE_ROWS,), jobs=jobs), BASE_ROWS)
                self.assertEqual(changed.check_selected(1, (BASE_ROWS,), jobs=jobs), BASE_ROWS)
                self.assertEqual(
                    [call.kwargs["check_counters"].snapshot()[Meter.OUTPUT_IDS] for call in forward.call_args_list],
                    [128, len(actual), len(actual), 128],
                )

            for columns, error, message in (
                ((left, different_right), ValueError, "prefix result"),
                ((left, [*right[:-1], replace(right[-1], after_ids=(V,))]), ValueError, "history ID"),
                ((left, [*right[:-1], replace(right[-1], child=(F, []))]),
                 InvalidCommitment, "history verdict"),
                ((left, [*right[:-1], replace(right[-1], after_ids=right[-1].after_ids[:-1])]),
                 InvalidCommitment, "missing generated history ID"),
            ):
                raw, count, root = encode_panel(pairs, columns)
                reader = Reader(raw, len(raw))
                with patch.object(history, "run", wraps=history.run) as forward:
                    with self.assertRaisesRegex(error, message):
                        ItemTable.read(reader, pairs, count, root, jobs=jobs)
                    forward.assert_not_called()
                self.assertEqual(reader.pos, 0)
                self.assertEqual(read((left, right)).commitments, clean.commitments)

            raw, count, root = encode_panel(pairs, (left, right))
            for missing in ((replace(first, draw=None), second), (replace(first, before=None), second),
                            (replace(first, after=None), second),
                            (replace(first, draw=replace(draw, schedule=None)), second),
                            (first, replace(second, draw=replace(draw, schedule=None)))):
                reader = Reader(raw, len(raw))
                with patch.object(jobs, "check_endpoint", wraps=jobs.check_endpoint) as cheap:
                    with self.assertRaisesRegex(Pending, "missing policy 1"):
                        ItemTable.read(reader, missing, count, root, jobs=jobs)
                    cheap.assert_not_called()
                self.assertEqual(reader.pos, 0)
                self.assertGreaterEqual(planner._used[0], resident + 2 * draw_memory + measure_retained_panel(clean)
                                        + measure_retained_panel(changed))
                self.assertEqual(read((left, right)).commitments, clean.commitments)
            self.assertEqual(count, 3120)
            minimum = measure_retained_panel(clean)
            self.assertGreater(minimum, len(raw))
            del clean, changed
            for neighbor in (-1, 0, 1):
                with self.subTest(retention_grant_offset=neighbor):
                    price = Policy1ItemTable.retained_memory
                    measurements = []

                    def price_at_handoff(table):
                        nonlocal available
                        measured = measure_retained_panel(table)
                        measurements.append(measured)
                        # The exact metadata size can vary as Python allocates instances.
                        available = resident + draw_memory + measured + PANEL_RESERVATION_MEMORY + neighbor
                        return price(table)

                    # Assembly and endpoint replay have their own scratch allowances.
                    with patch.object(Policy1ItemTable, "retained_memory", price_at_handoff):
                        if neighbor < 0:
                            with self.assertRaisesRegex(Pending, "local memory capacity"):
                                read((left, right))
                        else:
                            table = read((left, right))
                            self.assertEqual(planner._used[0] - resident - draw_memory,
                                             measurements[0] + PANEL_RESERVATION_MEMORY)
                            del table
                    self.assertEqual(len(measurements), 1)
                    available = 2 << 30
                    self.assertEqual(planner._used[0], resident)
            retained = read((left, right))
            baseline = planner._used[0]
            last_commitment = retained.commitments[-1]
            try:
                for field in ("header", "body"):
                    for proposed in (3119, 3120, 3121):
                        claim = proposed if field == "header" else count
                        data = raw if field == "header" or proposed == count else varint(proposed) + raw[2:]
                        reader = Reader(data, len(data))
                        with self.subTest(field=field, count=proposed):
                            with patch.object(jobs, "check_endpoint", wraps=jobs.check_endpoint) as cheap:
                                if proposed == count:
                                    table = ItemTable.read(reader, pairs, claim, root, jobs=jobs)
                                    self.assertEqual(table.root, root)
                                    self.assertEqual(cheap.call_count, 144)
                                    self.assertEqual(len(table.commitments), 2)
                                    self.assertEqual(sum(1 for _ in table.iter_pair(1)), 1560)
                                    self.assertGreaterEqual(planner._used[0] - baseline - draw_memory,
                                                            measure_retained_panel(table))
                                    del table
                                    reader.finish()
                                else:
                                    with self.assertRaisesRegex(ValueError, "item count"):
                                        ItemTable.read(reader, pairs, claim, root, jobs=jobs)
                                    cheap.assert_not_called()
                                    self.assertEqual(reader.pos, 0)
                            self.assertEqual(planner._used[0], baseline)
            finally:
                del retained
            self.assertEqual(planner._used[0], baseline)
            del last_commitment
            self.assertEqual(planner._used[0], resident)
            del columns, left, right, different_left, different_right
            self.assertEqual(planner._used[0], tokenizer_memory)
            empty_root = direct_root(())
            for signed, encoded in ((0, 0), (1, 0), (0, 1)):
                reader = Reader(varint(encoded))
                if signed == encoded:
                    self.assertEqual(Policy1ItemTable.read(reader, (), signed, empty_root, jobs=jobs).commitments, ())
                    reader.finish()
                else:
                    with self.assertRaisesRegex(ValueError, "item count"):
                        Policy1ItemTable.read(reader, (), signed, empty_root, jobs=jobs)
                    self.assertEqual(reader.pos, 0)
        self.assertEqual(planner._used, [0, 0, 0])

        # A mixed test history can still read its earlier Draw 1 panel unchanged.
        legacy = Draw(SEED, draw_vectors.CatalogAndDraw.fixture)
        pair = Comparison(1, legacy, self.before, self.before)
        scores, _, _ = evaluate(legacy, self.before)
        old = ItemTable.build((pair,), ((scores, scores),))
        raw = old.encode()
        restored = ItemTable.read(Reader(raw), (pair,), len(old.items), old.root)
        self.assertEqual((restored.encode(), restored.root), (raw, old.root))
        self.assertEqual(restored.statistics(), old.statistics())
        self.assertEqual(restored.check(SEED, bond=1, randbelow=lambda _n: 0)[1], None)

        migration = Policy1Draw.for_migration(draw_vectors.NET, SEED, bytes(32), draw_vectors.CatalogAndDraw.base)
        pair = Comparison(0, migration, self.before, self.before, SCORER)
        with JobExecution.for_test(SETTINGS, reserve=admitted) as jobs:
            with patch.object(jobs, "generated_job", wraps=jobs.generated_job) as generated:
                raw, count, root = encode_panel((pair,), (tuple(pair.produce(jobs)),))
                completed = ItemTable.read(Reader(raw), (pair,), count, root, jobs=jobs)
                self.assertEqual(count, BASE_ROWS)
                self.assertIsNone(completed.check_selected(0, range(count), jobs=jobs))
                generated.assert_not_called()

    def test_history_widths_and_final_stop(self):
        draw = self.draw((10,))
        position = BASE_ROWS
        with JobExecution.for_test(SETTINGS, tokenizer=tokenizer(), reserve=admitted) as jobs:
            job = jobs.generated_job(draw, position)
            ids = _answer(job)
            for bad in (-1, False, draw.schedule.rows, draw.schedule.rows + 1):
                with patch.object(jobs, "reservation", wraps=jobs.reservation) as reserve:
                    with self.assertRaisesRegex(ValueError, "policy 1 position"):
                        jobs.check_endpoint(draw, bad, (0, []), (STOP,))
                    reserve.assert_not_called()
            for good in (position - 1, position, position + 1, draw.schedule.rows - 1):
                jobs.check_endpoint(draw, good, (0, []), (STOP,))
            for size in (127, 128, 129):
                output = (0,) * (size - len(ids)) + ids
                if size > 128:
                    with patch.object(history, "generate", wraps=generate) as build:
                        with self.assertRaisesRegex(InvalidCommitment, "history length"):
                            check_history(draw, position, output, (F, []), jobs=jobs)
                        build.assert_not_called()
                else:
                    check_history(draw, position, output, (F, []), jobs=jobs)
            for output, value, message in (
                ((), 0, "history length"),
                ((STOP,), 0, None),
                ((STOP, 0), 0, "extra generated history IDs"),
                ((V - 2, STOP), 0, None),
                ((V - 1, STOP), 0, None),
                ((V, STOP), 0, "history ID range"),
                ((-1, STOP), 0, "history ID range"),
                ((0, STOP), 0, None),
                ((1, STOP), 0, None),
                ((0,) * 127, 0, "missing generated history ID"),
                ((0,) * 128, 0, None),
                ((CLOSE, CLOSE, *ids[1:]), 0, None),
                ((CLOSE, 154819, *ids[1:]), 0, None),
                ((CLOSE, 154820, *ids[1:]), 0, "extra generated history IDs"),
                ((CLOSE, 154821, *ids[1:]), 0, None),
                ((127, 102, *ids), F, None),
                ((127, *ids), 0, None),
                ((102, *ids), 0, None),
                (ids, 0, "history verdict"),
            ):
                with self.subTest(length=len(output), last=output[-1:] or None, message=message):
                    if message is None:
                        check_history(draw, position, output, (value, []), jobs=jobs)
                    else:
                        with self.assertRaisesRegex(InvalidCommitment, message):
                            check_history(draw, position, output, (value, []), jobs=jobs)
            for value in (-1, 0, 1, F - 1, F, F + 1):
                if value == F:
                    check_history(draw, position, ids, (value, []), jobs=jobs)
                elif value == 0:
                    check_history(draw, position, (STOP,), (value, []), jobs=jobs)
                else:
                    with self.assertRaises(ValueError):
                        check_history(draw, position, ids, (value, []), jobs=jobs)

            vocab = loads(tokenizer())["model"]["vocab"]
            for size in (8191, 8192, 8193):
                tail = size - 63 * 128 - (len(ids) - 2)
                thinking = (vocab["Ġ" * 128],) * 63 + tuple(
                    vocab["Ġ" * (1 << bit)] for bit in range(tail.bit_length()) if tail & (1 << bit)
                )
                output = thinking + ids
                self.assertLessEqual(len(output), 128)
                value = F if size <= 8192 else 0
                check_history(draw, position, output, (value, []), jobs=jobs)
                with self.assertRaisesRegex(InvalidCommitment, "history verdict"):
                    check_history(draw, position, output, (F - value, []), jobs=jobs)

            unused = (V - 1, STOP)
            scorer = Tiny(transitions(unused))
            self.assertEqual(jobs.score_endpoint(draw, position, scorer), ((0, []), unused))
            self.assertTrue(jobs.matches_endpoint(draw, position, scorer, (0, []), unused))

    def test_ten_calls_and_maximum_retrieval(self):
        draw = self.draw((2, 3), scale=2, level=7)
        with JobExecution.for_test(SETTINGS, tokenizer=tokenizer(), reserve=admitted) as jobs:
            for family in (2, 3):
                band = next(band for band in draw.schedule.bands if (band.family.id, band.level) == (family, 7))
                job = jobs.generated_job(draw, band.first)
                output = _answer(job)
                variants = [(output, F)]
                if family == 2:
                    variants.append((output[:-1] + (154827,), 0))
                else:
                    variants.append(((0,) * (16128 - len(output)) + output, F))
                    variants.append(((0,) * 16128, 0))
                prompt = []
                sink = InputSink(job, prompt.extend)
                generate(job, open_streams(job), sink)
                for ids, value in variants:
                    with patch.object(history, "replay", wraps=history.replay) as replay:
                        jobs.check_endpoint(draw, band.first, (value, []), ids)
                    counts = replay.call_args.kwargs["check_counters"].snapshot()
                    self.assertEqual(counts[Meter.OUTPUT_IDS], len(ids))
                    self.assertEqual(counts[Meter.TURNS], 10 if family == 2 else 1)
                    self.assertEqual(counts[Meter.INPUT_IDS], len(prompt) + (108 if family == 2 else 0))
                if family == 3:
                    self.assertEqual(len(prompt), 1032192)

    def test_full_logits_and_incremental_prefix(self):
        ids = (0, 154843, 5, 154829)
        scorer = Tiny(transitions(ids, tied=V - 1))
        prefix = [154822, 154824, OPEN]
        incremental = scorer.greedy_prefix_session()

        def oracle(tokens):
            cache = {}
            for token in tokens:
                _, _, logits = scorer.forward(token, cache)
            return max(range(V), key=lambda token: logits.get(token, 0))

        for expected in ids:
            self.assertEqual(incremental(prefix), oracle(prefix))
            self.assertEqual(oracle(prefix), expected)
            prefix.append(expected)
        reply = [154845, *([16] * 8), 154846, 154828, OPEN]
        prefix.extend(reply)
        self.assertEqual(incremental(prefix), oracle(prefix))
        self.assertEqual(oracle(prefix), 0)
        counterfactual = prefix[:-1] + [0]
        self.assertEqual(scorer.greedy_prefix_session()(counterfactual), oracle(counterfactual))
        self.assertEqual(oracle(counterfactual), 154843)
        negative = Tiny(words_model(TINY, [(EMBED, (OPEN, 0), UNIT), (NORM, (0,), UNIT),
                                            (HEAD, (0, 0), NEG_HALF)]))
        self.assertEqual(negative.greedy_prefix_session()([OPEN]), 1)
        self.assertEqual(Tiny(self.before).greedy_prefix_session()([OPEN]), 0)
        production = Production(Model.three_unit(PRODUCTION))
        greedy = production.greedy_prefix_session()
        for prefix in ([154822, OPEN], [154822, OPEN, 154829, *reply], [154822, OPEN, 154829, *reply, 0]):
            logits = production.predict(prefix).logits
            self.assertEqual(greedy(prefix), max(range(V), key=lambda token: logits.get(token, 0)))

    def test_attention_cache_updates_on_forced_continuation(self):
        attn = "layers.0.self_attn."
        writes = [
            (EMBED, (32, 0), UNIT), (EMBED, (33, 0), NEG_HALF),
            (EMBED, (OPEN, 0), UNIT), (EMBED, (OPEN, 1), UNIT),
            (HEAD, (3, 0), UNIT), (HEAD, (4, 1), UNIT),
            (NORM, (0,), UNIT), (NORM, (1,), UNIT),
            ("layers.0.input_layernorm.weight", (0,), UNIT),
            (attn + "v_conv1d.weight", (0, 0, 2), UNIT),
            (attn + "o_proj.weight", (0, 0), UNIT), (attn + "o_norm.weight", (0,), UNIT),
        ]
        writes.extend((attn + q + "_proj.weight", (0, 0), UNIT) for q in "qkv")
        writes.extend((attn + q + "_conv1d.weight", (0, 0, 3), UNIT) for q in "qkv")
        scorer = Tiny(words_model(TINY, writes))
        self.assertTrue(scorer.causal)

        def oracle(prefix):
            state = {}
            for token in prefix:
                _, _, logits = scorer.forward(token, state)
            return max(range(V), key=lambda token: logits.get(token, 0))

        reply = [154845, *([16] * 8), 154846, 154828, OPEN]
        for token, expected in ((32, 3), (33, 4)):
            prefix = [154822, 154824, OPEN]
            start = oracle(prefix)
            prefix_after_call = prefix + [CLOSE, 154843, 64, 154844, 154829] + reply
            prefix_after_call.extend((token, OPEN))
            self.assertEqual(oracle(prefix_after_call), expected)
            with patch.object(scorer, "forward", wraps=scorer.forward) as forward:
                check = scorer.greedy_prefix_session()
                self.assertEqual(check(prefix), start)
                self.assertEqual(check(prefix_after_call), expected)
                self.assertEqual([call.args[0] for call in forward.call_args_list], prefix_after_call)

    def test_pending_inputs_and_reservation_retry(self):
        draw = self.draw((10,))
        row, ids = (0, []), (STOP,)
        with JobExecution.for_test(SETTINGS, reserve=admitted) as jobs:
            with patch.object(history, "replay", wraps=history.replay) as replay:
                with self.assertRaisesRegex(Pending, "missing pinned generated tokenizer"):
                    jobs.check_endpoint(draw, BASE_ROWS, row, ids)
                replay.assert_not_called()
        with self.assertRaisesRegex(Pending, "missing pinned generated tokenizer"):
            with JobExecution.for_test(SETTINGS, tokenizer=b"invalid", reserve=admitted):
                self.fail("mismatched pin")
        with JobExecution.for_test(SETTINGS, reserve=None) as jobs:
            with self.assertRaisesRegex(Pending, "unknown local capacity"):
                with jobs.scorer(self.before, SCORER):
                    self.fail("unknown capacity")
        for key in ((5, "OutcomeEnabled"), (6, "Version")):
            center, *rest = SETTINGS[key]
            for value in (center - 1, center, center + 1):
                supplied = {**SETTINGS, key: (value, *rest)}
                if value == center:
                    with JobExecution.for_test(supplied, reserve=admitted):
                        pass
                else:
                    with self.assertRaisesRegex(InvalidRules, "requires policy 1 settings"):
                        with JobExecution.for_test(supplied, reserve=admitted):
                            self.fail("unexpected settings")

        with TemporaryFile() as backing:
            backing.write(b"pinned comparison range")
            backing.flush()
            with mmap(backing.fileno(), 0, access=ACCESS_READ) as mapped, ThreadPoolExecutor(1) as pool:
                pinned, released = Event(), Event()

                def hold():
                    view = memoryview(mapped)
                    pinned.set()
                    released.wait()
                    view.release()

                def reserve(request):
                    if request.operation == "history" and pinned.is_set() and not released.is_set():
                        return None
                    return nullcontext()

                worker = pool.submit(hold)
                try:
                    self.assertTrue(pinned.wait(5))
                    with JobExecution.for_test(SETTINGS, tokenizer=tokenizer(), reserve=reserve) as jobs:
                        with patch.object(history, "replay", wraps=history.replay) as replay:
                            with self.assertRaisesRegex(Pending, "insufficient local capacity for history"):
                                jobs.check_endpoint(draw, BASE_ROWS, row, ids)
                            replay.assert_not_called()
                        released.set()
                        worker.result(timeout=5)
                        jobs.check_endpoint(draw, BASE_ROWS, row, ids)
                finally:
                    released.set()

    def test_arithmetic_fault_finishes_other_endpoint(self):
        draw = self.draw((10,))
        pair = Comparison(1, draw, self.before, self.before, SCORER)
        with JobExecution.for_test(SETTINGS, tokenizer=tokenizer(), reserve=admitted) as jobs:
            with patch.object(Tiny, "greedy_prefix_session", side_effect=ScoreArithmetic("fault")):
                scorer = Tiny(self.before)
                with self.assertRaises(ScoreArithmetic):
                    jobs.score_endpoint(draw, BASE_ROWS, scorer)
            with jobs.scorer(self.before, SCORER) as scorer:
                with self.assertRaisesRegex(Pending, "missing policy 1 scorer inputs"):
                    with jobs.scorer(self.before, None):
                        self.fail("missing scorer")
                item = next(item for item in pair.produce(jobs) if item.position == BASE_ROWS)
                faulty = Tiny(self.before)
                with (
                    patch.object(faulty, "greedy_prefix_session", side_effect=ScoreArithmetic("fault")),
                    patch.object(jobs, "matches_endpoint", wraps=jobs.matches_endpoint) as score,
                ):
                    self.assertFalse(pair.matches_committed(item, (faulty, scorer), jobs=jobs))
                    self.assertEqual(score.call_count, 2)
