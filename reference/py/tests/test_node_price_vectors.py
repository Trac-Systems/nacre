"""Price, enclosure and bounded-read vectors for the isolated Python profile."""

from collections import Counter
from contextlib import ExitStack, contextmanager
from dataclasses import fields, replace
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from types import SimpleNamespace
import tracemalloc
import unittest
from random import Random
from unittest.mock import patch

from reference.py.nacre_ref import admission, capacity, node_stream, verification
from reference.py.nacre_ref.consensus import Body, Pending, V6, V7, item_total, package_length
from reference.py.nacre_ref.model import Model, PRODUCTION, TINY
from reference.py.nacre_ref.nbe import H, MAX_U64, MAX_U128, Reader, SpanReader, V1, Z, u64, varint
from reference.py.nacre_ref.node_jobs import JobExecution
from reference.py.nacre_ref.outcome import Family, Plan, Price, Registry
from reference.py.nacre_ref.scorer import Work
from reference.py.tests import test_node_framing as framing
from reference.py.tests import test_node_row_wire as rows
from reference.py.tests import test_node_job_execution as execution
from reference.py.tests.test_capacity import layouts

VECTORS = json.loads((Path(__file__).resolve().parents[2] /
                      "traces-node/prices/prices.json").read_text())
FACTORS = (1, 2, 4, 8, 16, 32, 64, 126)
MIB = 1048576
KERNEL_WIDTH = 1048576
SCORE_UNIT = 720000000000000
POSITION = 1073741824


def roster(mode):
    return Registry(tuple(replace(family, enabled=mode != "retrieval off" or family.id != 3)
                          for family in Registry.launch().families))


def schedule_for(scale, factor, mode="all"):
    level = FACTORS.index(factor)
    return Plan(scale, tuple(0 if mode == "mixed" and i == 3 else level for i in range(32))).schedule(roster(mode))


def endpoint_work():
    return {
        "tiny": Work(Model(TINY)),
        "launch": Work(Model(PRODUCTION)),
        "wider_residual": Work(Model(PRODUCTION.grow(0, None, 768))),
        "large": Work(Model(layouts()[2])),
    }


def price_for(work, **kwargs):
    return Price(work, sum(work.panel().values()), work.service(32767), **kwargs)


def tally(schedule):
    classes = Counter()
    for band in schedule.bands:
        classes[band.family.class_, band.factor] += band.quota
    return classes


def counts_for(registry, plan):
    # Price.scale takes half-counts, including two contributions at level zero.
    counts = [[0] * 8 for _ in range(2)]
    for family, level in zip(registry.families, plan.levels, strict=True):
        if family.enabled:
            counts[family.class_][0] += 1
            counts[family.class_][level] += 1
    return counts


class Prices(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = endpoint_work()

    def test_exact_position_sums(self):
        for name, work in self.work.items():
            with self.subTest(layout=name):
                self.assertEqual([work.base, work.pool, work.attend, work.cold, work.packed_bytes,
                                  sum(work.panel().values()), work.service(32767)], VECTORS["layouts"][name])
                # For the short cases, inspect the serial position sum as well
                # as the production prefix function. Expected totals are literals.
                for n, expected in VECTORS["prefixes"][name]:
                    with self.subTest(n=n):
                        if n <= 2053:
                            base, pool, attend = VECTORS["layouts"][name][:3]
                            terms = (base + pool * (l // 4) + attend * (4 * min(512, l // 4) + l % 4)
                                     for l in range(1, n + 1))
                            self.assertEqual(sum(terms), expected)
                        self.assertEqual(work.prefix(n), expected)
        launch = self.work["launch"]
        self.assertEqual([launch.position(l) for l in (2050, 2051, 2052, 2053)],
                         [219927136, 219931488, 219919552, 219923904])
        for method in (launch.position, launch.prefix):
            for value in (-1, 0, KERNEL_WIDTH + 1):
                with self.subTest(method=method.__name__, value=value), self.assertRaises(ValueError):
                    method(value)
            for value in (1, 2, KERNEL_WIDTH - 1, KERNEL_WIDTH):
                self.assertGreater(method(value), 0)
        for n, g in ((0, 1), (1, 0), (KERNEL_WIDTH, 1), (KERNEL_WIDTH - 1, 2)):
            with self.subTest(n=n, g=g), self.assertRaisesRegex(ValueError, "generation work"):
                launch.generation(n, g)
        self.assertEqual(launch.generation(KERNEL_WIDTH - 1, 1), 383961253619616)
        self.assertEqual(launch.generation(KERNEL_WIDTH - 2, 1), 383960741425312)
        self.assertEqual(launch.generation(1, 1), 13678647648)

    def test_capacity_matrix_and_work_dominant_slots(self):
        for name, mode, r, k, row_count, factor, expected_work, expected_bytes, expected_slots in VECTORS["matrix"]:
            with self.subTest(layout=name, roster=mode, scale=r, k=k, factor=factor):
                work = self.work[name]
                schedule = schedule_for(r, factor, mode)
                price = price_for(work, exponent=k.bit_length() - 1)
                with patch.object(schedule.__class__, "job", side_effect=AssertionError("price expanded jobs")):
                    measured = price.panel(schedule)
                self.assertEqual((schedule.rows, max((b.factor for b in schedule.bands), default=1)),
                                 (row_count, factor))
                self.assertEqual(measured, (expected_work, expected_bytes))
                self.assertEqual(price.slots(measured), expected_slots)
                self.assertEqual(node_stream.row_bounds(schedule)[1] + 65536 + 56, expected_bytes)
        legacy = self.work["large"]
        cap = capacity.Capacity(score=9)
        self.assertEqual(capacity.score_limits(cap, cap, sum(legacy.panel().values()),
                                               legacy.service(32767)).slots, 23)
        self.assertEqual(price_for(self.work["launch"]).slots((1282446778629120, 743360)), 1)
        self.assertEqual(price_for(self.work["launch"]).slots((3610961153686528, 1914320)), 0)

    def test_slot_work_and_byte_boundaries(self):
        work = self.work["launch"]
        price = price_for(work, exponent=3)
        self.assertEqual([price.slots((v, 743360)) for v in (1439999999999999, 1440000000000000,
                                                            1440000000000001)], [3, 3, 2])
        price = price_for(work)
        self.assertEqual([price.slots((131437182843904, v)) for v in (1048575, 1048576, 1048577)],
                         [1, 1, 0])
        for fixed, unit in ((0, "work"), (1, "bytes")):
            for reserve in (-1, 0, 1, 2, MAX_U128 - 1, MAX_U128, MAX_U128 + 1):
                with self.subTest(field=unit, reserve=reserve):
                    panel = [131437182843904, 145840]
                    panel[fixed] = reserve
                    if 0 < reserve <= MAX_U128:
                        self.assertIn(price.slots(panel), (0, 1))
                    else:
                        with self.assertRaisesRegex(ValueError, "outcome comparison reserve"):
                            price.slots(panel)
        initial = capacity.Capacity(5, 1, 3, 2)
        live = capacity.Capacity(4, 3, 2, 0)
        self.assertEqual(live.for_landing(initial), capacity.Capacity(4, 1, 2, 0))
        self.assertEqual(initial.for_landing(live), capacity.Capacity(4, 1, 2, 0))
        self.assertEqual(initial.registrations, 2)

    def test_launch_job_counters_and_dense_envelope(self):
        work = self.work["launch"]
        schedule = schedule_for(1, 1)
        vector = VECTORS["launch_first"]
        self.assertEqual(tally(schedule), {(0, 1): vector["short_jobs"], (1, 1): vector["retrieval_jobs"]})
        self.assertEqual(sum(b.quota * b.input_ids for b in schedule.bands), vector["input_ids"])
        self.assertEqual(sum(b.quota * b.output_ids for b in schedule.bands), vector["output_ids"])
        for key in ("build_work", "check_work"):
            self.assertEqual(sum(134217728 * b.quota * b.factor for b in schedule.bands), vector[key])
        panel, _ = price_for(work).panel(schedule)
        self.assertEqual(capacity.work_charge((panel, panel), vector["positions"]), (vector["regular_work"],) * 2)
        self.assertEqual(8 * SCORE_UNIT - 4 * panel, vector["four_pass_headroom"])
        maximum = node_stream.row_bounds(schedule)[1]
        self.assertEqual(maximum, vector["row_bytes"])
        self.assertEqual(len(varint(schedule.rows)), 2)
        self.assertEqual(sum((2, 1, 101802, 1, 1, 1, 32989, 3667, 2, maximum)), vector["body_bytes"])
        package = package_length(vector["body_bytes"], 2199737025, 4294967296, MAX_U64)
        self.assertEqual(package, vector["package_bytes"])
        self.assertEqual(node_stream.part_count(package), vector["parts"])
        proof_upper = 147 * 68 + maximum + 2104 * (34 + 19 + 32 * 12)
        self.assertEqual(proof_upper, vector["comparison_route_bytes"])
        self.assertLess(proof_upper, 4194304)

    def test_upper_job_counters_by_band_and_widest_history(self):
        vector = VECTORS["upper"]
        schedule = schedule_for(8192, 126)
        self.assertEqual(tally(schedule), {(0, 1): 2031616, (0, 126): 2031616,
                                           (1, 1): 262144, (1, 126): 262144})
        factor_counts = Counter()
        for band in schedule.bands:
            factor_counts[band.factor] += band.quota
        self.assertEqual((factor_counts[1], factor_counts[126]), (vector["low_jobs"], vector["high_jobs"]))
        self.assertEqual(sum(factor_counts.values()), vector["jobs"])
        factor_sum = sum(factor * count for factor, count in factor_counts.items())
        self.assertEqual(factor_sum, vector["factor_sum"])
        self.assertEqual(sum(b.quota * b.input_ids for b in schedule.bands), vector["input_ids"])
        self.assertEqual(sum(b.quota * b.output_ids for b in schedule.bands), vector["output_ids"])
        for key in ("build_work", "check_work"):
            self.assertEqual(factor_sum * 134217728, vector[key])
        self.assertEqual(node_stream.row_bounds(schedule), (vector["row_min"], vector["row_max"]))
        self.assertEqual(schedule.score_bytes(), 41303438)
        k = 17179869184
        price = price_for(self.work["launch"], exponent=34)
        work, size = price.panel(schedule)
        self.assertEqual(MIB * k // size, vector["byte_slots"])
        self.assertEqual(SCORE_UNIT * k // work - 1, vector["work_slots"])
        self.assertEqual(price.slots((work, size)), vector["work_slots"])
        long = next(b for b in schedule.bands if b.family.class_ == 1 and b.level == 7)
        self.assertEqual((long.input_ids, long.output_ids, long.decoded_bytes),
                         (vector["long_input"], vector["long_output"], vector["long_decoded_bytes"]))
        self.assertEqual(long.input_ids + long.output_ids, vector["long_context"])
        self.assertEqual(43 + 8 * long.output_ids, vector["long_row_bytes"])
        self.assertLess(long.input_ids + long.output_ids, KERNEL_WIDTH)

    def test_production_and_local_replay_are_priced_separately(self):
        for name, n, factor, a, pair, j in VECTORS["endpoints"]:
            with self.subTest(layout=name, n=n, factor=factor):
                work = self.work[name]
                g = 128 * factor
                extra = 268435456 * factor
                self.assertEqual(work.generation(n, g) + extra, a)
                self.assertEqual(2 * (work.cold + a), pair)
                self.assertEqual(work.prefix(n + g) + extra, j)
        launch = self.work["launch"]
        self.assertEqual(2 * (launch.check_auxiliary((8320,)) + 268435456),
                         VECTORS["launch_first"]["retrieval_check_pair"])

    def test_private_sample_price_vectors(self):
        for name, r, level, positions, old, extra, total in VECTORS["samples"]:
            with self.subTest(layout=name, scale=r, level=level):
                work = self.work[name]
                schedule = schedule_for(r, FACTORS[level])
                old_slots = (30, 2, 16, 1)
                self.assertEqual(2 * work.check_endpoint(old_slots), old)
                outcome_slots = [(b, (b.quota + 31) // 32) for b in schedule.bands]
                self.assertEqual(sum(old_slots) + sum(q for _, q in outcome_slots), positions)
                increased = 2 * sum(q * (work.prefix(b.input_ids + b.output_ids) + 268435456 * b.factor)
                                    for b, q in outcome_slots)
                self.assertEqual(increased, extra)
                self.assertEqual(old + increased, total)
        self.assertGreater(VECTORS["samples"][-1][-1], 1120000000000000)

    def test_partial_comparison_total_allowance_and_delivery_positions(self):
        for scale, level, item_count, expected, fits in VECTORS["partial_comparison"]:
            with self.subTest(scale=scale, level=level, item_count=item_count):
                schedule = schedule_for(scale, FACTORS[level])
                row_count = schedule.rows
                self.assertEqual(item_count % row_count, 0)
                pages = (row_count + 30) // 31
                depth = (item_count - 1).bit_length()
                maximum = node_stream.row_bounds(schedule)[1]
                total = 147 * pages + maximum + row_count * (53 + 32 * depth)
                self.assertEqual(total, expected)
                self.assertEqual(total <= 4 * MIB, fits)
        self.assertEqual(16 * 1050680 + 4 * MIB, VECTORS["partial_attempt_bytes"])

        vector = VECTORS["useful_delivery"]
        work = self.work["launch"]
        parent = capacity.ParentDelivery(sum(work.panel().values()), work.service(32767), vector["coefficients"])
        positions = vector["stored_positions"]
        full = positions + schedule_for(4, 4).retrieval_positions()
        self.assertEqual(full, vector["with_retrieval"])
        for count, expected in zip((positions, full), vector["points_at_128"], strict=True):
            delivery = capacity.Delivery(score=count * vector["endpoints"] * vector["coefficients"])
            self.assertEqual(delivery.points(parent, capacity.Capacity(score=7))[0], expected)
        self.assertEqual(schedule_for(2, 2, "retrieval off").retrieval_positions(), 0)
        delivery = capacity.Delivery(score=positions * vector["endpoints"] * vector["coefficients"])
        self.assertEqual(delivery.points(parent, capacity.Capacity(score=5))[0],
                         vector["points_without_retrieval_at_32"])

    def test_scale_and_level_edges_before_job_expansion(self):
        registry = roster("all")
        for value, legal in ((-1, False), (0, True), (1, True), (2, True), (3, False), (4, True),
                             (4095, False), (4096, True), (4097, False), (8191, False), (8192, True),
                             (8193, False), (2**32 - 1, False), (2**32, False)):
            with self.subTest(scale=value):
                plan = Plan(value, (0,) * 32)
                if legal:
                    self.assertEqual(Plan.decode(plan.encode(registry), registry), plan)
                else:
                    with self.assertRaisesRegex(ValueError, "outcome scale"):
                        plan.schedule(registry)
        for level in (-1, 0, 1, 6, 7, 8):
            with self.subTest(level=level):
                plan = Plan(2, (level,) + (0,) * 31)
                if 0 <= level <= 7:
                    self.assertEqual(Plan.decode(plan.encode(registry), registry), plan)
                else:
                    with self.assertRaisesRegex(ValueError, "outcome plan levels"):
                        plan.schedule(registry)
        with self.assertRaisesRegex(ValueError, "outcome scale 1"):
            Plan(1, (0, 1) + (0,) * 30).schedule(registry)
        self.assertEqual(Plan(1, (0,) * 3 + (7,) + (0,) * 28).schedule(roster("retrieval off")).rows, 2040)

    def test_scale_reserves_each_resource_and_saturates(self):
        work = self.work["launch"]
        low = Registry(tuple(replace(f, enabled=f.id == 0) for f in Registry.launch().families))
        counts = counts_for(low, Plan.initial(low))
        for exp, expected in ((0, 0), (1, 1), (2, 1)):
            self.assertEqual(price_for(work, exponent=exp).scale(counts, 0), expected)
        panel, _ = price_for(work).panel(Plan(1, (0,) * 32).schedule(low))
        self.assertEqual(panel, 161106775571456)
        for service, chosen in ((956678599543807, 1), (956678599543808, 1), (956678599543809, 0)):
            price = Price(work, 131437182843904, service, exponent=1)
            self.assertEqual(3 * panel + POSITION + service - 2 * SCORE_UNIT, service - 956678599543808)
            self.assertEqual(price.scale(counts, 0), chosen)
        for reveal, chosen in ((951199, 1), (951200, 1), (951201, 0)):
            self.assertEqual(price_for(work, reveal_bytes=reveal, exponent=1).scale(counts, 0), chosen)
        for unit, chosen in ((MAX_U128 - 1, 8192), (MAX_U128, 8192)):
            self.assertEqual(price_for(work, score_unit=unit, exponent=MAX_U64).scale(counts, 8192), chosen)
        for unit in (-1, 0, MAX_U128 + 1):
            with self.assertRaisesRegex(ValueError, "outcome score budget"):
                price_for(work, score_unit=unit)
        for exp in (-1, MAX_U64 + 1):
            with self.assertRaisesRegex(ValueError, "outcome score budget"):
                price_for(work, exponent=exp)

    def test_widened_comparison_row_counts_and_scale(self):
        # A family changes the two-comparison item count by 32. The byte
        # envelope exceeds u64 at all three counts, so check the item count
        # separately at the row-count interface.
        limit = 576460752303423391
        work = self.work["launch"]
        price = price_for(work, exponent=127)
        for families, total in (
                (limit - 1, 18446744073709551568),
                (limit, 18446744073709551600),
                (limit + 1, 18446744073709551632)):
            with self.subTest(families=families, total=total):
                rows = 1544 + 16 * families
                if total <= MAX_U64:
                    self.assertEqual(item_total(rows, 2, 0), total)
                else:
                    with self.assertRaisesRegex(ValueError, "item count overflow"):
                        item_total(rows, 2, 0)
                self.assertEqual(price.scale(((2 * families,) + (0,) * 7, (0,) * 8), 0), 0)
        for total in (MAX_U64 - 1, MAX_U64, MAX_U64 + 1):
            with self.subTest(total=total):
                if total <= MAX_U64:
                    self.assertEqual(item_total(total, 1, 0), total)
                else:
                    with self.assertRaisesRegex(ValueError, "item count overflow"):
                        item_total(total, 1, 0)


class PrefixSource:
    """A virtual row range that permits reading only its count prefix."""

    def __init__(self, value):
        self.prefix = varint(value)
        self.calls = []

    def read_at(self, offset, length):
        self.calls.append((offset, length))
        if offset + length > len(self.prefix):
            raise AssertionError("row data read during count preflight")
        return self.prefix[offset:offset + length]


class Enclosures(unittest.TestCase):
    def assert_upper_bound(self, limit, operation, reason):
        self.assertIsNotNone(operation(limit - 1))
        self.assertIsNotNone(operation(limit))
        with self.assertRaisesRegex(ValueError, reason):
            operation(limit + 1)

    def test_logical_row_stream_and_count_preflight(self):
        plan = schedule_for(8192, 126)
        for width, allowed in ((224852599, False), (224852600, True), (224852601, True),
                               (298496244087, True), (298496244088, True), (298496244089, False)):
            with self.subTest(row_bytes=width):
                source = PrefixSource(4589064)
                size = len(source.prefix) + width
                reader = SpanReader(node_stream.Span(source, 0, size, 4096), size)
                if allowed:
                    span = node_stream.read_row_span(reader, 4589064, plan, 1, 0)
                    self.assertEqual(span.length, width)
                else:
                    with self.assertRaisesRegex(ValueError, "item span"):
                        node_stream.read_row_span(reader, 4589064, plan, 1, 0)
                self.assertEqual(source.calls, [(0, 1), (1, 1), (2, 1), (3, 1)])
        for declared in (4589063, 4589064, 4589065):
            for header_count in (4589063, 4589064, 4589065):
                with self.subTest(declared=declared, header=header_count):
                    source = PrefixSource(declared)
                    total = len(source.prefix) + 224852600
                    r = SpanReader(node_stream.Span(source, 0, total, 4096), total)
                    if declared == header_count == 4589064:
                        self.assertEqual(node_stream.read_row_span(r, header_count, plan, 1, 0).length,
                                         224852600)
                    else:
                        with self.assertRaisesRegex(ValueError, "item count"):
                            node_stream.read_row_span(r, header_count, plan, 1, 0)
        pairs = 4019718198244
        self.assertEqual(pairs, MAX_U64 // 4589064)
        self.assertEqual(item_total(4589064, pairs - 1, 0), (pairs - 1) * 4589064)
        self.assertEqual(item_total(4589064, pairs, 0), pairs * 4589064)
        src = PrefixSource(MAX_U64)
        span = node_stream.Span(src, 0, len(src.prefix), 4096)
        with self.assertRaisesRegex(ValueError, "item count overflow"):
            node_stream.read_row_span(SpanReader(span, span.length), MAX_U64, plan, pairs + 1, 0)
        self.assertEqual(src.calls, [])

    def test_counter_widths_and_migration_distinction(self):
        for delta in (-1, 0, 1):
            value = MAX_U64 + delta
            if delta <= 0:
                self.assertEqual(item_total(1, value, 0), value)
            else:
                with self.assertRaisesRegex(ValueError, "item count overflow"):
                    item_total(1, value, 0)
            value = MAX_U128 + delta
            if delta <= 0:
                self.assertEqual(item_total(0, value, 0), 0)
            else:
                with self.assertRaisesRegex(ValueError, "comparison count"):
                    item_total(0, value, 0)
        with self.assertRaisesRegex(ValueError, "comparison count overflow"):
            item_total(0, MAX_U128, 1)
        for pairs, reason in ((MAX_U128 // 2, "item count overflow"),
                              (MAX_U128 // 2 + 1, "item product overflow"),
                              (MAX_U128 // 2 + 2, "item product overflow")):
            with self.assertRaisesRegex(ValueError, reason):
                item_total(2, pairs, 0)
        for migration, result in ((-1, None), (0, 0), (1, 1544), (2, None)):
            if result is None:
                with self.assertRaisesRegex(ValueError, "comparison count"):
                    item_total(1544, 0, migration)
            else:
                self.assertEqual(item_total(1544, 0, migration), result)
        self.assertEqual(item_total(1544, 1, 0), 1544)

    def test_work_and_byte_limits_apply_independently(self):
        live = capacity.Capacity(score=4, data=1, positions=1, registrations=1)
        effective = capacity.Capacity(score=3)
        score = capacity.score_limits(live, effective, 131437182843904, 16339945549728)
        self.assertEqual((score.regular, score.block), (5760000000000000, 11520000000000000))
        panel = 1282446778629120
        self.assert_upper_bound(score.regular,
                                lambda ceiling: capacity.check_work_limits(
                                    score, (panel, ceiling - panel), 0), "score budget")
        self.assert_upper_bound(score.block,
                                lambda ceiling: capacity.check_work_limits(
                                    score, (panel, panel), 0, (ceiling - 2 * panel,)), "score budget")
        self.assert_upper_bound(MAX_U128,
                                lambda ceiling: capacity.work_charge((panel, panel), 0, (ceiling - 2 * panel,)),
                                "work overflow")
        self.assertEqual(capacity.work_charge((), 0, (panel, panel), other_positions=1),
                         (0, 2564894631000064))
        with self.assertRaisesRegex(ValueError, "regular panels"):
            capacity.work_charge((), 1)
        with self.assertRaisesRegex(ValueError, "regular panels"):
            capacity.work_charge((panel,), 0)
        self.assertEqual(capacity.work_charge((panel, 156006672432128, panel), 0),
                         (2720900229690368,) * 2)
        self.assert_upper_bound(MAX_U64, lambda v: package_length(1, v - 1, MAX_U128, MAX_U128),
                                "availability length")
        self.assert_upper_bound(MAX_U128, lambda v: capacity.work_charge((), 0, (v,)), "work overflow")
        self.assert_upper_bound(4294967296, lambda v: package_length(1, v, 4294967296, MAX_U64), "payload budget")
        self.assert_upper_bound(4294967297, lambda v: package_length(1, v - 1, MAX_U64, 4294967297),
                                "availability length")
        for value in (MAX_U128 - 1, MAX_U128, MAX_U128 + 1):
            with self.assertRaisesRegex(ValueError, "availability length" if value < MAX_U128 + 1 else "package sum overflow"):
                package_length(1, value - 1, MAX_U128, MAX_U128)
        self.assertEqual([node_stream.part_count(n) for n in (1, 2, MIB - 1, MIB, MIB + 1,
                         2 * MIB - 1, 2 * MIB, 2 * MIB + 1, MAX_U64 - 1, MAX_U64)],
                         [1, 1, 1, 1, 2, 2, 2, 3, 17592186044416, 17592186044416])
        for value in (-1, 0, MAX_U64 + 1):
            with self.assertRaisesRegex(ValueError, "package length"):
                node_stream.part_count(value)

    def test_one_unit_limits_and_decay_floor(self):
        one = capacity.edit_limits(capacity.Capacity())
        for field in fields(admission.Usage):
            name = field.name
            limit = getattr(one, "cells" if name == "source_cells" else name)
            with self.subTest(field=name, limit=limit):
                self.assert_upper_bound(limit,
                    lambda v: admission.check_regular_one_unit(admission.Usage(**{name: v}), 0, True,
                                                                300000000000000),
                    f"accepted {name}")
                with self.assertRaisesRegex(ValueError, f"accepted {name}"):
                    admission.Usage().add(admission.Usage(**{name: -1}), one)
        self.assert_upper_bound(300000000000000,
            lambda w: admission.check_regular_one_unit(admission.Usage(), w, True, 300000000000000),
            "keyless comparison")
        with self.assertRaisesRegex(ValueError, "keyless comparison"):
            admission.check_regular_one_unit(admission.Usage(), -1, True, 300000000000000)
        with self.assertRaisesRegex(ValueError, "keyless comparison"):
            admission.check_regular_one_unit(admission.Usage(), 0, False, 300000000000000)
        for panel, threshold in ((131437182843904, 279215384979360), (1282446778629120, 2581234576549792)):
            for budget in (threshold - 1, threshold, threshold + 1):
                with self.subTest(panel=panel, budget=budget):
                    if budget < threshold:
                        with self.assertRaisesRegex(ValueError, "forward work"):
                            capacity.check_forward(panel, 16339945549728, 1, budget, 12)
                    else:
                        self.assertEqual(capacity.check_forward(panel, 16339945549728, 1, budget, 12),
                                         max(SCORE_UNIT, threshold))
        for text in (3, 4, 5):
            if text == 3:
                with self.assertRaisesRegex(ValueError, "representation"):
                    capacity.check_forward(131437182843904, 16339945549728, 1, SCORE_UNIT, 12, text_bytes=text)
            else:
                self.assertEqual(capacity.check_forward(131437182843904, 16339945549728, 1,
                                                        SCORE_UNIT, 12, text_bytes=text), SCORE_UNIT)

    def test_migration_job_and_both_alternative_outcomes(self):
        bounds = capacity.edit_limits(capacity.Capacity(4, 4, 4, 4))
        outcome = admission.MigrationOutcome(131437182843904, 16339945549728, 12, True, bounds, SCORE_UNIT)
        after = replace(outcome, worst_panel=156006672432128, service=18964578127264)

        def migrate(*, diff=(0, 0), measured=(131437182843904,) * 2, outcomes=(outcome, after)):
            return admission.check_migration((1, 1, 1), (1, 1, 1), diff, measured, outcomes,
                                             historical_service=16339945549728)

        self.assertEqual(migrate().reserves, (542089750667168, 593853362421152))
        for index, threshold in enumerate((542089750667168, 593853362421152)):
            for budget in (threshold - 1, threshold, threshold + 1):
                cases = [outcome, after]
                cases[index] = replace(cases[index], score_budget=budget)
                with self.subTest(path=index, budget=budget):
                    if budget < threshold:
                        with self.assertRaisesRegex(ValueError, "migration forward work"):
                            migrate(outcomes=cases)
                    else:
                        self.assertEqual(migrate(outcomes=cases).reserves[index], threshold)
        self.assert_upper_bound(300000000000000,
                                lambda w: migrate(measured=(1, w - 1)), "migration job work")
        self.assert_upper_bound(17179869184, lambda raw: migrate(diff=(0, raw)), "migration footprint")
        self.assert_upper_bound(32768, lambda n: migrate(diff=(n, 0), measured=(1, 1)), "migration footprint")

    def test_one_unit_enclosure_at_exact_scheduled_byte_reserve(self):
        registry = Registry(tuple(Family(i, enabled=True) for i in range(56)))
        schedule = Plan(1, (0,) * 56).schedule(registry)
        self.assertEqual((schedule.rows, node_stream.row_bounds(schedule)[1]), (2440, 1036280))
        key = framing.TestKey(bytes([19]) * 32, bytes([20]) * 32)
        payload = framing.fixture(0).payload()
        reveal = framing.opening(key, payload)
        head = V7 + b"\x00\x00\x00\x01" + framing.improvement((reveal,))
        row_wire = b"".join(framing.rows(schedule, 1, full=True))
        raw = head + varint(2440) + row_wire
        header = framing.header(raw, item_count=2440, payloads=(payload,))

        class ReadBytes:
            def read_at(self, offset, length):
                return raw[offset:offset + length]

        span = node_stream.Span(ReadBytes(), 0, len(raw), 4096)
        for reveal_limit in (12239, 12240, 12241):
            with self.subTest(reveal_limit=reveal_limit):
                limits = replace(framing.LIMITS, reveal_bytes=reveal_limit)
                if reveal_limit == 12241:
                    with self.assertRaisesRegex(ValueError, "one-unit slot bytes"):
                        node_stream.frame_body(span, header, limits, schedule=schedule,
                                               transition=None, migration=False)
                else:
                    framed = node_stream.frame_body(span, header, limits, schedule=schedule,
                                                    transition=None, migration=False)
                    self.assertEqual(framed.openings.length, len(reveal))
                    self.assertEqual(framed.rows.length, 1036280)
                    self.assertEqual(framed.counted_rows.length, framed.rows.length + 2)
                    self.assertEqual(framed.improvement.length - framed.openings.length, 349)
                    self.assertEqual(len(raw),
                                     5 + 349 + len(reveal) + 2 + framed.rows.length)
                    self.assertEqual(1036280 + 56 + reveal_limit, MIB + reveal_limit - 12240)
        # Registration retention uses each start's original exponent.
        self.assertEqual(capacity.byte_limits(capacity.Capacity(), (0, 2)),
                         (118489088, 4413521920))


class ReadMeter:
    def __init__(self):
        self.maximum = 0
        self.total = 0
        self.calls = 0

    def wrap(self, read):
        def measured(offset, length):
            data = read(offset, length)
            self.calls += 1
            self.total += len(data)
            self.maximum = max(self.maximum, len(data))
            return data
        return measured


class BoundedReads(unittest.TestCase):
    def test_measured_allocation_uses_remaining_disk_allowance(self):
        data = b"temporary allocation"
        digest = H("block-body", data)
        with TemporaryDirectory() as directory:
            unit = os.statvfs(directory).f_frsize
            rounded = (len(data) + unit - 1) // unit * unit
            measured = (rounded // 512 + 8) * 512
            limit = node_stream.Resources(4 * MIB, 4 * MIB, 2)
            pool = node_stream.Reservations(lambda: limit, directory, chunk_bytes=4096)
            original = os.fstat

            def fstat(fd):
                stat = original(fd)
                return SimpleNamespace(st_blocks=measured // 512 if stat.st_size else 0)

            with pool.hold(disk=unit), patch.object(node_stream.os, "fstat", side_effect=fstat):
                for delta in (-1, 0, 1):
                    with self.subTest(disk=measured + delta):
                        limit = replace(limit, disk=unit + measured + delta)
                        source = framing.ShortInput(data, quantum=1)
                        retained = node_stream.retain(source, len(data), "block-body", digest, pool)
                        if delta < 0:
                            with self.assertRaisesRegex(Pending, "local disk capacity"):
                                with retained:
                                    self.fail("unexpected retention")
                            self.assertEqual(source.calls, 1)
                        else:
                            with retained as span:
                                self.assertEqual(span[:len(data)], data)
                                self.assertEqual(pool._used[1:], [unit + measured, 1])
                        self.assertGreater(source.calls, 0)
                        self.assertEqual(pool._used, [0, unit, 0])
            self.assertEqual(pool._used, [0, 0, 0])

    def test_retained_reads_and_concurrent_pin_with_exact_local_limits(self):
        schedule = schedule_for(1, 1)
        encoded_count = varint(2104)
        # Only the source fixture is assembled before measurement. Subsequent
        # operations use the reference's independently authenticated file copy.
        data = encoded_count + b"".join(framing.rows(schedule, 1, full=True))
        expected = H("block-body", data)
        self.assertEqual(expected.hex(), VECTORS["retained_digest"])
        self.assertEqual(len(data), 677770)
        with TemporaryDirectory() as directory:
            page = os.statvfs(directory).f_frsize
            rounded = (len(data) + page - 1) // page * page
            limit = node_stream.Resources(4 * MIB, 4 * MIB, 4)
            pool = node_stream.Reservations(lambda: limit, directory, chunk_bytes=4096)
            descriptor_dir = "/dev/fd"
            descriptors = len(os.listdir(descriptor_dir))
            blocks_peak = 0
            for disk in (rounded - 1, 4 * MIB):
                for files in (0, 1, 2):
                    with self.subTest(disk=disk, files=files):
                        limit = replace(limit, disk=disk, files=files)
                        source = framing.ShortInput(data, 3072)
                        if disk < rounded or files < 1:
                            with self.assertRaisesRegex(Pending, "local disk capacity" if disk < rounded
                                                        else "local files capacity"):
                                with node_stream.retain(source, len(data), "block-body", expected, pool):
                                    self.fail("unexpected retention")
                            self.assertEqual(source.calls, 0)
                        else:
                            with node_stream.retain(source, len(data), "block-body", expected, pool) as span:
                                self.assertEqual(span.length, len(data))
                                file = span.source._file
                                stat = os.fstat(file.fileno())
                                self.assertEqual(stat.st_size, len(data))
                                blocks_peak = max(blocks_peak, stat.st_blocks * 512)
                                self.assertGreaterEqual(pool._used[1], max(rounded, stat.st_blocks * 512))
                                self.assertEqual(len(os.listdir(descriptor_dir)), descriptors + 1)
                        self.assertEqual(pool._used, [0, 0, 0])
                        self.assertEqual(len(os.listdir(descriptor_dir)), descriptors)
            limit = node_stream.Resources(4 * MIB, 4 * MIB, 4)
            source = framing.ShortInput(data, 3072)
            with node_stream.retain(source, len(data), "block-body", expected, pool) as span:
                meter = ReadMeter()
                with patch.object(span.source, "read_at", side_effect=meter.wrap(span.source.read_at)):
                    def read_rows():
                        with span.reserve_reader():
                            reader = SpanReader(span, span.length)
                            region = node_stream.read_row_span(reader, 2104, schedule, 1, 0)
                            from reference.py.nacre_ref.nbe import hash_parts
                            return hash_parts("block-body", region.chunks(), region.length)

                    self.assertEqual(read_rows(), H("block-body", data[2:]))
                    ready, finish = Event(), Event()

                    def pinned_reader():
                        with span.retain_pin(), span.reserve_reader():
                            if span[0:2] != encoded_count:
                                return
                            ready.set()
                            finish.wait(5)

                    reader = Thread(target=pinned_reader)
                    reader.start()
                    try:
                        self.assertTrue(ready.wait(5))
                        used = 8192 + 2 * (32768 + 4 * 4096)
                        previous = meter.calls
                        for memory in (None, used - 1, used, used + 1):
                            with self.subTest(memory=memory):
                                limit = None if memory is None else node_stream.Resources(memory, 4 * MIB, 1)
                                if memory is None or memory < used:
                                    with self.assertRaisesRegex(Pending, "local memory capacity"):
                                        read_rows()
                                    self.assertEqual(meter.calls, previous)
                                else:
                                    self.assertEqual(read_rows(), H("block-body", data[2:]))
                    finally:
                        finish.set()
                        reader.join(5)
                    self.assertFalse(reader.is_alive())
                    limit = node_stream.Resources(4 * MIB, 4 * MIB, 4)
                    # Remove the call-recording mock from the heap measurement.
                clean = ReadMeter()
                with patch.object(span.source, "read_at", new=clean.wrap(span.source.read_at)):
                    tracemalloc.start()
                    try:
                        answer = read_rows()
                        _, heap_peak = tracemalloc.get_traced_memory()
                    finally:
                        tracemalloc.stop()
                self.assertEqual(answer, H("block-body", data[2:]))
                self.assertEqual((clean.maximum, clean.total, clean.calls), (4096, 677770, 168))
                self.assertLess(heap_peak, 32768 + 4 * 4096)
                actual = os.fstat(span.source._file.fileno()).st_blocks * 512
                self.assertGreaterEqual(pool._used[1], max(rounded, actual))
                if os.environ.get("NACRE_PRICE_VECTORS_MEASURE"):
                    import resource
                    print(f"retained-read reserved_disk={pool._used[1]} rounded_disk={rounded} "
                          f"measured_disk={actual} earlier_disk_peak={blocks_peak} files=1 heap_peak={heap_peak} "
                          f"read_max={clean.maximum} read_total={clean.total} rss_peak={resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}")
            self.assertEqual(pool._used, [0, 0, 0])

    def test_mixed_history_package_scan_with_repeated_payload_and_long_row(self):
        registry = Registry(tuple(replace(f, enabled=f.id == 3) for f in Registry.launch().families))
        schedule = Plan(2, (0, 0, 0, 7) + (0,) * 28).schedule(registry)
        key = framing.TestKey(bytes([21]) * 32, bytes([22]) * 32)
        payload = framing.fixture(0).payload()
        reveal = framing.opening(key, payload)
        old_body = Body().encode()
        old = framing.header(old_body, version=V6).mine(ids=(framing.GENESIS,))
        old.check_work((framing.GENESIS,), (0,), 8, framing.NET)

        def row_bytes():
            for comparison in (1, 2):
                for position, row in enumerate(framing.rows(schedule, comparison)):
                    if comparison == 1 and position == 1671:
                        yield framing.row(1, position, 25, 63, 0, 16128, V7)
                    else:
                        yield row

        body = V7 + b"\x00\x00\x00\x01" + framing.improvement((reveal, reveal))
        wire = body + varint(3344) + b"".join(row_bytes())
        header = framing.header(wire, item_count=3344, payloads=(payload, payload),
                                item_root=framing.panel_root((row_bytes(),)))
        header = replace(header, height=2, parent=old.id, time_ms=1200000, bond=1).mine(
            key, grant=framing.GRANT, ids=(framing.GENESIS, old.id))
        header.check_work((framing.GENESIS, old.id), (0, 600000), 8, framing.NET)
        self.assertEqual(len(header.encode()), 3997)
        reads = []

        @contextmanager
        def lookup(owner):
            reads.append(owner)
            self.assertEqual(owner, H("edit-payload", payload))
            yield framing.ShortInput(payload), len(payload)

        with TemporaryDirectory() as directory:
            pool = node_stream.Reservations(lambda: node_stream.Resources(4 * MIB, 4 * MIB, 4),
                                             directory, chunk_bytes=4096)
            with node_stream.open_package(framing.ShortInput(old_body), len(old_body), old,
                                          framing.LIMITS, pool) as package:
                self.assertEqual(old_body, b"".join(package.chunks()))
                self.assertEqual(Body.decode(old_body, header=old).encode(), old_body)
            self.assertEqual(pool._used, [0, 0, 0])
            source = framing.ShortInput(wire, 3072)
            with node_stream.open_package(source, len(wire), header, framing.LIMITS, pool,
                                          pins=framing.PINS, payloads=lookup, schedule=schedule) as package:
                span = package.ranges.rows
                meter = ReadMeter()
                descriptors = pool._used[2]
                expected = H("block-body", framing.row(1, 1671, 25, 63, 0, 16128, V7))
                from reference.py.nacre_ref.nbe import hash_parts

                with patch.object(span.source, "read_at", new=meter.wrap(span.source.read_at)):
                    tracemalloc.start()
                    try:
                        count = 0
                        for count, item in enumerate(package.rows(), 1):
                            if count == 1672:
                                self.assertEqual(item.length, 129067)
                                self.assertEqual(hash_parts("block-body", item.chunks(), item.length), expected)
                        _, observed = tracemalloc.get_traced_memory()
                    finally:
                        tracemalloc.stop()
                self.assertEqual(count, 3344)
                self.assertEqual(span.length, 269802)
                self.assertEqual(meter.maximum, 4096)
                self.assertLess(observed, 32768 + 4 * 4096)
                self.assertEqual((len(reads), len(package._payloads), descriptors), (1, 1, 3))
                self.assertEqual(b"".join(package.chunks()), wire + payload * 2)
                if os.environ.get("NACRE_PRICE_VECTORS_MEASURE"):
                    print(f"row-scan rows={count} max={meter.maximum} total={meter.total} "
                          f"calls={meter.calls} heap_peak={observed} package_disk={pool._used[1]} files={descriptors}")
            self.assertEqual(pool._used, [0, 0, 0])

    def test_page_rounded_native_meter_detects_an_omitted_live_buffer(self):
        # Calibrate with anonymous scratch. mincore observes page residency
        # independently of the Python allocator and Reservations counters.
        import ctypes
        import mmap

        unit = mmap.PAGESIZE
        request = 2 * unit + 1
        length = 3 * unit
        libc = ctypes.CDLL(None, use_errno=True)
        mincore = libc.mincore
        mincore.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p)
        mincore.restype = ctypes.c_int
        probe = (ctypes.c_ubyte * 3)()
        with mmap.mmap(-1, length) as region:
            address = ctypes.addressof(ctypes.c_ubyte.from_buffer(region))
            for offset in range(0, request, unit):
                region[offset] = 1
            self.assertEqual(mincore(address, length, probe), 0, ctypes.get_errno())
            observed = unit * sum(bool(page & 1) for page in probe)
            self.assertEqual(observed, length)

            def verify_reservation(available):
                self.assertLessEqual(observed, available, "unreserved resident scratch")

            for reserved in (length - 1, length, length + 1):
                if reserved < length:
                    with self.assertRaisesRegex(AssertionError, "unreserved resident scratch"):
                        verify_reservation(reserved)
                else:
                    verify_reservation(reserved)
            with self.assertRaisesRegex(AssertionError, "unreserved resident scratch"):
                verify_reservation(length - unit)
            if os.environ.get("NACRE_PRICE_VECTORS_MEASURE"):
                print(f"scratch requested={request} page={unit} resident={observed}")


def streamed_path(pair, target, make_item, *, pairs=1):
    """Build the actual list path without retaining a list of rows or IDs."""
    from reference.py.nacre_ref.nbe import list_branch

    selected = None

    def leaves():
        nonlocal selected
        for column in range(pairs):
            current = replace(pair, number=column + 1)
            for position, (kind, ordinal, cap) in enumerate(rows.recipes(pair.draw)):
                item = make_item(current, position, kind, ordinal, cap)
                raw = rows.item_bytes(item, wide=True)
                if column * pair.draw.schedule.rows + position == target:
                    selected = item, raw
                yield rows.item_id(current, raw, wide=True)

    digest, path = list_branch(leaves(), target, pair.draw.schedule.rows * pairs)
    return digest, path, *selected


def minimal_item(pair, position, kind, ordinal, cap):
    score = rows.endpoint(kind, 0)
    history = (0,) if cap else ()
    return verification.ItemResult(pair.number, position, kind, ordinal, score, score, history, history)


class ProofAndBilling(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        execution.JobExecutionTests.setUpClass()
        cls.fixture = execution.JobExecutionTests()

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.pool = node_stream.Reservations(lambda: node_stream.Resources(2 << 30, 32 << 20, 8),
                                             directory.name, chunk_bytes=4096)

    def test_real_path_and_compact_filing_billing_components(self):
        from reference.py.nacre_ref import grants, ledger, rewards, transactions
        from reference.py.nacre_ref.nbe import verify_list

        vector = VECTORS["compact_filing"]
        draw = self.fixture.draw(tuple(range(32)))
        pair = verification.Comparison(1, draw, self.fixture.before, self.fixture.before, execution.SCORER)
        block = H("block-body", b"V3 compact filing billing")
        sender = framing.TestKey(bytes([41]) * 32, bytes([42]) * 32)
        producer = framing.TestKey(bytes([43]) * 32, bytes([44]) * 32)
        mining = framing.TestKey(bytes([45]) * 32, bytes([46]) * 32)
        amount = grants.required_bond(rewards.PEAK, 0)
        account, grant = grants.open_grant(producer.account, Z,
            ledger.Account(amount + grants.grant_setup_quote(True).deposit, producer.rule),
            mining.public, amount, 1000)
        book = ledger.Ledger({sender.account: ledger.Account(500000, sender.rule), producer.account: account})
        book.settings = execution.SETTINGS
        book.save_mining_grant(producer.account, grant)
        height = 12960
        self.assertEqual(draw.schedule.rows, vector["rows"])
        with JobExecution.for_test(execution.SETTINGS, resources=self.pool) as jobs:
            with jobs.scorer(pair.before, pair.scorer_definition) as scorer:
                actual, _ = jobs.score_endpoint(draw, 0, scorer)

            def first_row(current, position, kind, ordinal, cap):
                item = minimal_item(current, position, kind, ordinal, cap)
                return replace(item, baseline=actual, child=actual) if position == 0 else item

            item_root, path, item, raw = streamed_path(pair, 0, first_row)
            digest = rows.item_id(pair, raw, wide=True)
            self.assertEqual(path[18], vector["siblings"])
            self.assertTrue(verify_list(path, digest, item_root, 0, 2104, 2104))
            proof = b"\x03\x00" + block + raw + path
            self.assertEqual(verification.bind_policy1_dispute(
                proof, block, (pair,), 2104, item_root, jobs=jobs), (0, pair, item))

        filing = transactions.CompactFiling(block, digest, path)
        self.assertEqual(len(filing.encode()) - 1, vector["filing_bytes"])
        terms = transactions.ExamLimits(settings=book.settings, policy=1)
        tx = transactions.Tx(framing.NET, transactions.Participant(sender.account), (filing,),
                             400000, 0, height, policy=1)
        signed = tx.signed(sender)
        self.assertEqual(len(signed), vector["signed_bytes"])
        decoded = transactions.decode_signed(signed, terms)
        self.assertEqual(decoded[0], tx)
        working = book.copy()
        _, payer, _, intrinsic, _ = transactions.inclusion(
            working, len(signed), decoded, framing.NET, height, 1, policy=1)
        self.assertEqual(payer, sender.account)
        self.assertEqual(intrinsic + 1000, vector["dispatch_units"])
        deposit = working.parameter(8, "ScoreDeposit")
        self.assertEqual(deposit, vector["deposit"])
        equal = working.copy()
        equal.debit(payer, deposit)
        uphold = working.copy()
        share, _ = grants.split_forfeiture(amount)
        uphold.save_mining_grant(producer.account, replace(grant, free=0))
        uphold.award(height + working.parameter(7, "Maturity"), payer, share)
        self.assertEqual(intrinsic + 1000 + transactions.writes(working, equal), vector["equality_units"])
        self.assertEqual(intrinsic + 1000 + transactions.writes(working, uphold), vector["mismatch_units"])
        self.assertEqual(book.spendable(payer), 500000)
        self.assertEqual(book.mining_grant(producer.account).free, amount)

        for depth in (63, 64, 65):
            # Exercise only outer count/length framing here. These bytes are
            # never passed as an authenticated path.
            with self.subTest(depth=depth):
                structural = V1 + u64(0) + u64(MAX_U64) + varint(depth) + bytes(32 * depth)
                encoded = V1 + block + digest + structural
                if depth == 65:
                    with self.assertRaises(ValueError):
                        transactions.CompactFiling.read(Reader(encoded))
                else:
                    cursor = Reader(encoded)
                    self.assertEqual(transactions.CompactFiling.read(cursor).path, structural)
                    cursor.finish()
                    self.assertEqual(len(encoded), 85 + 32 * depth)

    def test_active_filing_can_read_the_bonded_header_prefix(self):
        from reference.py.nacre_ref.grants import ScoreHeader

        raw = V7 + bytes(5)
        header = replace(framing.header(raw), bond=1000000)
        self.assertEqual(len(header.core), 574)
        compact_target = ScoreHeader.decode(header.core, policy=1)
        self.assertEqual((compact_target.height, compact_target.bond), (1, 1000000))
        with self.assertRaisesRegex(ValueError, "version"):
            ScoreHeader.decode(header.core, policy=0)

    def test_long_row_path_and_canonical_bounds_before_scoring(self):
        draw = self.fixture.draw((3,), scale=2, level=7)
        pair = verification.Comparison(1, draw, self.fixture.before, self.fixture.before, execution.SCORER)
        count = draw.schedule.rows
        target = count - 1
        block = H("block-body", b"V3 maximum row")

        def longest(current, position, kind, ordinal, cap):
            item = minimal_item(current, position, kind, ordinal, cap)
            if position == target:
                return replace(item, before_ids=(0,) * cap, after_ids=(0,) * cap)
            return item

        digest, path, item, raw = streamed_path(pair, target, longest)
        self.assertEqual(len(raw), 129067)
        bound = b"\x03\x00" + block + raw + path
        with JobExecution.for_test(execution.SETTINGS, resources=self.pool) as jobs:
            with patch.object(jobs, "scorer", wraps=jobs.scorer) as score:
                self.assertEqual(verification.bind_policy1_dispute(
                    bound, block, (pair,), count, digest, jobs=jobs), (target, pair, item))
                for size in (131167, 131168, 131169):
                    with self.subTest(size=size):
                        reason = "trailing bytes" if size <= 131168 else "item dispute size"
                        with self.assertRaisesRegex(ValueError, reason):
                            verification.bind_policy1_dispute(
                                bound + bytes(size - len(bound)), block, (pair,), count, digest, jobs=jobs)
                for history in (16127, 16128, 16129):
                    def replace_last(current, position, kind, ordinal, cap):
                        original = longest(current, position, kind, ordinal, cap)
                        if position == target:
                            return replace(original, after_ids=(0,) * history)
                        return original

                    rebound, actual_path, _, variant = streamed_path(pair, target, replace_last)
                    proof = b"\x03\x00" + block + variant + actual_path
                    if history <= 16128:
                        self.assertEqual(verification.bind_policy1_dispute(
                            proof, block, (pair,), count, rebound, jobs=jobs)[0], target)
                    else:
                        with self.assertRaises(ValueError):
                            verification.bind_policy1_dispute(proof, block, (pair,), count, rebound, jobs=jobs)
                score.assert_not_called()
                self.assertEqual(verification.bind_policy1_dispute(
                    bound, block, (pair,), count, digest, jobs=jobs), (target, pair, item))
            self.assertEqual(self.pool._used, [0, 0, 0])

    def test_claimed_job_replay_on_shared_endpoint_and_rebound_false_histories(self):
        from reference.py.nacre_ref.families.api import InvalidCommitment
        from reference.py.nacre_ref.scorer import F

        draw = self.fixture.draw((10,))
        position = 1544
        count = draw.schedule.rows
        block = H("block-body", b"V3 shared endpoint")
        with JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(), resources=self.pool) as jobs:
            job = jobs.generated_job(draw, position)
            truth = (0, *execution._answer(job))
            after = execution.transitions(truth, tied=1)
            left = verification.Comparison(1, draw, self.fixture.before, after, execution.SCORER)
            right = replace(left, number=2, before=after, after=self.fixture.before)
            with jobs.scorer(left.before, left.scorer_definition) as scorer:
                left_score, left_ids = jobs.score_endpoint(draw, position, scorer)
            with jobs.scorer(after, left.scorer_definition) as scorer:
                right_score, right_ids = jobs.score_endpoint(draw, position, scorer)
            self.assertEqual((right_score, right_ids), ((F, []), truth))
            selected = verification.ItemResult(1, position, 25, 0, left_score, right_score, left_ids, right_ids)
            adjacent = replace(selected, comparison=2, baseline=right_score, before_ids=right_ids,
                               child=left_score, after_ids=left_ids)
            with patch.object(jobs, "matches_endpoint", wraps=jobs.matches_endpoint) as calls:
                loads = []
                for pair, item in ((left, selected), (right, adjacent)):
                    with ExitStack() as stack:
                        scorers = tuple(stack.enter_context(jobs.scorer(model, pair.scorer_definition))
                                        for model in (pair.before, pair.after))
                        loads.extend(scorer.model.id for scorer in scorers)
                        self.assertTrue(pair.matches_committed(item, scorers, jobs=jobs))
                self.assertEqual(calls.call_count, 4)
                self.assertEqual(loads, [left.before.id, after.id, after.id, left.before.id])

            thinking = (1, *right_ids[1:])
            jobs.check_endpoint(draw, position, right_score, thinking)
            for item, semantic in ((replace(selected, child=(0, [])), False),
                                   (replace(selected, after_ids=thinking), True),
                                   (replace(selected, after_ids=right_ids[:-1]), False),
                                   (replace(selected, after_ids=(*right_ids, 0)), False),
                                   (selected, True)):
                with self.subTest(value=item.child[0], ids=len(item.after_ids), semantic=semantic):
                    def variant(pair, pos, kind, ordinal, cap):
                        return item if pos == position else minimal_item(pair, pos, kind, ordinal, cap)

                    digest, path, _, raw = streamed_path(left, position, variant)
                    proof = b"\x03\x00" + block + raw + path
                    bound_index, _, bound = verification.bind_policy1_dispute(
                        proof, block, (left,), count, digest, jobs=jobs)
                    self.assertEqual((bound_index, bound), (position, item))
                    if not semantic:
                        with self.assertRaises(InvalidCommitment):
                            jobs.check_endpoint(draw, position, item.child, item.after_ids)
                    with (jobs.scorer(left.before, left.scorer_definition) as a,
                          jobs.scorer(left.after, left.scorer_definition) as b,
                          patch.object(jobs, "matches_endpoint", wraps=jobs.matches_endpoint) as replayed):
                        self.assertEqual(left.matches_committed(bound, (a, b), jobs=jobs), item == selected)
                        self.assertEqual(replayed.call_count, 2)

            bad = replace(selected, ordinal=1)
            def duplicate(pair, pos, kind, ordinal, cap):
                return bad if pos == position else minimal_item(pair, pos, kind, ordinal, cap)

            digest, path, _, raw = streamed_path(left, position, duplicate)
            proof = b"\x03\x00" + block + raw + path
            with patch.object(jobs, "matches_endpoint", wraps=jobs.matches_endpoint) as replayed:
                with self.assertRaisesRegex(ValueError, "draw row"):
                    verification.bind_policy1_dispute(proof, block, (left,), count, digest, jobs=jobs)
                replayed.assert_not_called()

    def test_partial_route_minima_from_real_paths(self):
        from reference.py.nacre_ref import service
        from reference.py.nacre_ref.exam import Policy1Draw
        from reference.py.nacre_ref.nbe import blob, list_branch, verify_list
        from reference.py.nacre_ref.outcome import FrozenPlan

        tiny = Body().encode()
        digest, path = list_branch(iter((tiny,)), 0, 1)
        self.assertTrue(verify_list(path, tiny, digest, 0, 1, 1))
        block = H("block-body", tiny)
        single_part = V1 + block + blob(tiny) + path
        self.assertEqual(len(single_part), 61)
        self.assertEqual([service._possible_length(71, n) for n in (60, 61, 62, 1050679, 1050680, 1050681)],
                         [False, True, True, True, True, False])

        # Thirty-two short families yield 2056 rows. The last eight leaves
        # occupy their own right subtree after the first 2048 leaves.
        from reference.py.nacre_ref.catalog import View
        from reference.py.tests import test_node_pool_draw as draw_vectors

        registry = Registry((*roster("retrieval off").families, Family(32, enabled=True)))
        frozen = FrozenPlan(registry, Plan(1, (0,) * 33))
        source = draw_vectors.CatalogAndDraw
        raw_pool = draw_vectors.pool3(source.old_raw, registry)
        pool_id = H("exam-pool", raw_pool)
        catalog = source.load(pool_id, {**source.objects, (30, pool_id): raw_pool}, registry=registry)
        expanded = Policy1Draw.from_view(execution.SEED, View(catalog), frozen)
        pair = verification.Comparison(1, expanded, self.fixture.before, self.fixture.before, execution.SCORER)
        digest, path, item, raw = streamed_path(pair, 2055, minimal_item)
        self.assertEqual((expanded.schedule.rows, len(raw), path[18]), (2056, 49, 4))
        dispute = b"\x03\x00" + block + raw + path
        single = b"\x02\x00" + block + expanded.id + pair.before.id + pair.after.id + u64(0) + u64(2055)
        single += b"\x01" + dispute
        self.assertEqual(len(single), 377)
        self.assertEqual([service._possible_length(72, n) for n in (376, 377, 378, 4194303, 4194304, 4194305)],
                         [False, True, True, True, True, False])
        self.assertEqual(147 + 31 * 131168, 4066355)
        with JobExecution.for_test(execution.SETTINGS, resources=self.pool) as jobs:
            with patch.object(jobs, "scorer", wraps=jobs.scorer) as score:
                self.assertEqual(verification.bind_policy1_dispute(
                    dispute, block, (pair,), 2056, digest, jobs=jobs), (2055, pair, item))
                score.assert_not_called()

    def test_public_bulk_inventory_accepts_first_byte_above_inline(self):
        from reference.py.nacre_ref import service

        sizes = (2647, 2648, 2649, 131167, 131168, 131169)
        self.assertEqual([service._possible_length(70, n) for n in sizes],
                         [True, True, True, True, True, False])

    def test_partial_find_can_request_one_absolute_leaf(self):
        from reference.py.nacre_ref import service

        block = H("block-body", b"V3 absolute leaf selector")
        key = b"\x01" + bytes(31)
        page = V1 + u64(1) + bytes([72]) + block + Z + u64(2055)
        self.assertEqual(service._find(Reader(page)).index, 2055)
        single = page[:43] + key + page[75:]
        query = service._find(Reader(single))
        self.assertEqual((query.key, query.index), (key, 2055))

    def test_proof_commits_to_suffix_of_twenty_three_comparisons(self):
        draw = self.fixture.draw(tuple(range(32)))
        pair = verification.Comparison(1, draw, self.fixture.before, self.fixture.before, execution.SCORER)
        block = H("block-body", b"V3 filed comparison and committed suffix")
        count = 48392
        self.assertEqual(23 * draw.schedule.rows, count)

        def changed_last(current, position, kind, ordinal, cap):
            item = minimal_item(current, position, kind, ordinal, cap)
            return replace(item, child=(1, [])) if current.number == 23 and position == 0 else item

        clean_root, clean_path, clean_item, clean_row = streamed_path(pair, 0, minimal_item, pairs=23)
        rebound, path, item, row = streamed_path(pair, 0, changed_last, pairs=23)
        self.assertEqual((item, row), (clean_item, clean_row))
        self.assertEqual(path[18], 16)
        self.assertNotEqual(clean_root, rebound)
        self.assertNotEqual(clean_path, path)
        pairs = tuple(replace(pair, number=i) for i in range(1, 24))
        with JobExecution.for_test(execution.SETTINGS, resources=self.pool) as jobs:
            prefix = b"\x03\x00" + block + row
            with self.assertRaisesRegex(ValueError, "list proof"):
                verification.bind_policy1_dispute(prefix + clean_path, block, pairs, count, rebound, jobs=jobs)
            self.assertEqual(verification.bind_policy1_dispute(
                prefix + path, block, pairs, count, rebound, jobs=jobs), (0, pair, item))

    def test_large_pair_and_auxiliary_allowance_in_isolated_q_arithmetic(self):
        # The reference exposes prices and selected replay separately. This
        # exercises the policy-1 allowance arithmetic before private selection.
        cheapest = 25474339756032
        expensive = 2355768601012720
        default_budget = 1120000000000000
        candidates = (cheapest, expensive)
        auxiliary = 16339945549728

        def q_for(costs, budget, aux):
            total = aux
            for q, price in enumerate(sorted(costs, reverse=True)[:4]):
                total += price
                if total > budget:
                    return q
            return min(4, len(costs))

        self.assertEqual(q_for(candidates, default_budget, 0), 0)
        self.assertEqual(q_for(candidates, default_budget, auxiliary), 0)
        single = 2372108546562448
        self.assertEqual(single, expensive + auxiliary)
        self.assertEqual([q_for(candidates, b, auxiliary) for b in (single - 1, single, single + 1)],
                         [0, 1, 1])
        both = 2397582886318480
        self.assertEqual(both, single + cheapest)
        self.assertEqual([q_for(candidates, b, auxiliary) for b in (both - 1, both, both + 1)], [1, 2, 2])
        self.assertEqual([q_for((cheapest,), default_budget, n) for n in (1094525660243967,
                                                                          1094525660243968,
                                                                          1094525660243969)], [1, 1, 0])
        selections = [Random(i).sample(range(len(candidates)), 1)[0] for i in range(16)]
        self.assertEqual(set(selections), {0, 1})

    def test_history_width_and_id_bound_each_side_of_bound_row(self):
        draw = self.fixture.draw((10,))
        pair = verification.Comparison(1, draw, self.fixture.before, self.fixture.before, execution.SCORER)
        block = H("block-body", b"V3 counted history boundaries")
        count = draw.schedule.rows
        target = 1544
        with JobExecution.for_test(execution.SETTINGS, resources=self.pool) as jobs:
            for field in ("before_ids", "after_ids"):
                histories = [(0,) * n for n in (0, 1, 2, 127, 128, 129)]
                histories += [(154878,), (154879,), (154880,)]
                for ids in histories:
                    with self.subTest(field=field, length=len(ids), final=ids[-1:] or None):
                        def variant(current, pos, kind, ordinal, cap):
                            row = minimal_item(current, pos, kind, ordinal, cap)
                            return replace(row, **{field: ids}) if pos == target else row

                        digest, path, item, raw = streamed_path(pair, target, variant)
                        proof = b"\x03\x00" + block + raw + path
                        if 1 <= len(ids) <= 128 and ids[0] < 154880:
                            self.assertEqual(verification.bind_policy1_dispute(
                                proof, block, (pair,), count, digest, jobs=jobs), (target, pair, item))
                        else:
                            error = "history count" if not ids else "history ID" if len(ids) == 1 else "length"
                            with self.assertRaisesRegex(ValueError, error):
                                verification.bind_policy1_dispute(proof, block, (pair,), count, digest, jobs=jobs)
            self.assertEqual(self.pool._used, [0, 0, 0])
