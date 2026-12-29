import unittest
from dataclasses import replace
from fractions import Fraction
from math import prod
from struct import pack_into

from reference.py.nacre_ref.capacity import (
    POINT, POSITION_WORK, Capacity, ComparisonDelivery, Controller, Delivery, ParentDelivery, byte_limits,
    check_forward, check_work_limits, edit_limits, historical_service, layout_prices, score_limits, scoring_coefficients,
    useful_delivery, work_charge,
)
from reference.py.nacre_ref.edits import Edit, Op
from reference.py.nacre_ref.model import EMBED, HEAD, NORM, MAX_U64, Model, PRODUCTION, Region, TINY
from reference.py.nacre_ref.nbe import V1, Z, blob, seq, string, u8, varint
from reference.py.nacre_ref.scorer import Work
from reference.py.tests.test_model import uniform_production


PARENT = ParentDelivery(131437182843904, 16339945549728, 197897824)

def layouts():
    return (
        PRODUCTION,
        uniform_production(2048, 45, 6144, 896, 32, (32, 128), (16, 256, 256, 768, 512, 8, 128)),
        uniform_production(4096, 45, 12288, 2048, 288, (64, 128), (64, 256, 256, 1536, 512, 32, 128)),
    )


def with_words(model, name, words):
    profile = model.profile
    ordinal = profile.ordinals[name]
    tensor = profile.layout[ordinal]
    fields = dict(model.fields)
    for position, word in words:
        chunk, offset = tensor.address(position)
        raw = bytearray(fields.get((ordinal, chunk), bytes(4 * tensor.length(chunk))))
        pack_into("<I", raw, 4 * offset, word)
        fields[ordinal, chunk] = bytes(raw)
    return Model(profile, fields)


class CapacityTests(unittest.TestCase):
    def controller(self, observations, initial=Capacity()):
        controller = Controller(capacity=initial)
        history = [controller]
        for height in range(1, 169):
            controller = controller.advance(PARENT, height, observations.get(height, Delivery()))
            history.append(controller)
        return history

    def test_delivery_thresholds_rounding_and_undo(self):
        for resource, full in enumerate((Delivery(score=720000000000000), Delivery(data=1 << 32),
                                         Delivery(positions=32768), Delivery(registrations=4))):
            history = self.controller(dict.fromkeys(range(1, 9), full))
            expected = [0, 0, 0, 0]
            expected[resource] = 1
            self.assertEqual(history[167].capacity, Capacity())
            self.assertEqual(tuple(history[168].capacity), tuple(expected))
            self.assertEqual(history[167].advance(PARENT, 168), history[168])
            self.assertEqual(history[168].height + 1, 169)
            self.assertEqual(history[168].height + 1 + 17, 186)
        full = Delivery(data=1 << 33)
        for heights in (4, 7):
            self.assertEqual(self.controller(dict.fromkeys(range(1, heights + 1), full), Capacity(data=1))[-1]
                             .capacity, Capacity(data=1))
        three = dict.fromkeys(range(1, 4), full)
        three[4] = Delivery(data=(1 << 33) - 1)
        self.assertEqual(self.controller(three, Capacity(data=1))[-1].capacity, Capacity())
        self.assertEqual(self.controller(dict.fromkeys(range(1, 17), Delivery(data=1 << 31)))[-1]
                         .capacity, Capacity(data=1))
        self.assertEqual(Delivery(data=1 << 34).points(PARENT, Capacity())[1], POINT)
        self.assertEqual(Delivery(data=1).points(PARENT, Capacity(data=1))[1], 0)
        self.assertEqual(Delivery(data=1).points(PARENT, Capacity(data=MAX_U64))[1], 0)
        controller = Controller(capacity=Capacity(9, 9, 9, 9))
        for height in range(1, 1321):
            controller = controller.advance(PARENT, height)
            if height == 1319:
                self.assertEqual(tuple(controller.capacity), (1, 1, 1, 1))
        self.assertEqual(controller.capacity, Capacity())
        first_window = {i: Delivery(positions=32768) for i in range(1, 8)}
        first_window[144] = Delivery(positions=32768)
        history = self.controller(first_window)
        self.assertEqual(history[-1].capacity.positions, 1)
        # Replay the replaced observation, then the same descendants.
        fork = history[143].advance(PARENT, 144)
        for height in range(145, 169):
            fork = fork.advance(PARENT, height)
        self.assertEqual(fork.capacity.positions, 0)

    def test_partial_delivery_and_live_denominators(self):
        positions = 273280 + 131072
        numerator = 2 * (197898336 - 512) * positions
        self.assertEqual(numerator, 160040761860096)
        delivery = Delivery(numerator, 4, 1, 1, 1)
        self.assertEqual(delivery.points(PARENT, Capacity()), (954680330, 4, 131072, 1073741824))
        self.assertEqual(delivery.points(PARENT, Capacity(1, 1, 1, 1)), (477340165, 2, 65536, 536870912))
        self.assertEqual(Delivery(destinations=1).points(PARENT, Capacity())[3], 65536)
        self.assertEqual(Delivery(registrations=1, destinations=32768).points(PARENT, Capacity())[3], POINT // 2)
        for count, exponent in ((35, 0), (36, 1)):
            history = self.controller(dict.fromkeys(range(1, count + 1), Delivery(score=numerator)))
            self.assertEqual(history[-1].capacity, Capacity(score=exponent))
        for exponent, expected in ((0, 36), (6, Fraction(9, 16)), (12, Fraction(9, 1024))):
            self.assertEqual(Fraction(144 * delivery.points(PARENT, Capacity(registrations=exponent))[3], POINT),
                             expected)
        for live, anchor in ((Capacity(4, 4, 1, 0), Capacity(5, 1, 2, 6)),
                             (Capacity(5, 1, 2, 6), Capacity(4, 4, 1, 0))):
            effective = live.for_landing(anchor)
            self.assertEqual(effective, Capacity(4, 1, 1, 0))
            panel, service = layout_prices(layouts()[1])
            self.assertEqual(score_limits(live, effective, panel, service).slots, 3)
            self.assertEqual(delivery.points(PARENT, live)[0], 954680330 >> live.score)
        self.assertEqual(byte_limits(Capacity(), (6, 0))[0], (33 + 16 * 65) << 20)

    def test_quantization_drops_padding_and_unwritten_scale_neighbors(self):
        base = with_words(Model(PRODUCTION), EMBED, (((0, 0), 0x3f800000),))
        base = with_words(base, NORM, (((0,), 0x3f800000),))
        base = with_words(base, HEAD, (((1, 0), 0x3f800000),))
        ordinal = base.profile.ordinals[HEAD]
        area = lambda col: Region(ordinal, ((0, 1), (col, col + 1)))
        op = lambda col: Op(0, area(col), (0x3f800000,))
        one, sixteen = 0x3f800000, 0x41800000
        before = with_words(base, HEAD, (((0, 0), 0x3d000000),))  # 1/32
        final = with_words(before, HEAD, (((0, 1), sixteen), ((0, 2), 0x80000000), ((0, 3), 1)))
        comparisons = (ComparisonDelivery(1, b"u", (op(0),)),
                       ComparisonDelivery(1, b"v", (op(1), op(2), op(3))))
        observation = useful_delivery(base, (base, before, final), comparisons, 10)
        self.assertEqual(observation, Delivery(80, 4, 1, 1, 1, 4, 10))
        replaced = with_words(final, HEAD, (((0, 2), 0), ((0, 3), 0)))
        self.assertEqual(useful_delivery(base, (base, before, replaced), comparisons, 10), observation)
        low_rank_zero = Region(ordinal, ((0, 98304), (0, 512)))
        unchanged_area = Region(ordinal, ((1, 98305), (0, 512)))
        padded = (replace(comparisons[0], operations=(*comparisons[0].operations, Op(3, unchanged_area))), comparisons[1])
        self.assertEqual(useful_delivery(base, (base, before, final), padded, 10), observation)
        for multiplier in (1, 2, 512):
            rank = 64 * multiplier
            m, n = low_rank_zero.lengths
            self.assertEqual((low_rank_zero.cells(), len({j for j, _, _ in low_rank_zero.runs(base.profile)})),
                             (50331648, 768))
            self.assertEqual((m * n * rank, 4 * ((m + n) * rank + 1)),
                             (3221225472 * multiplier, 25296896 * multiplier + 4))
        both = with_words(before, HEAD, (((0, 4), one),))
        separate = useful_delivery(base, (base, before, both), (
            comparisons[0], ComparisonDelivery(1, b"v", (op(4),))), 10)
        pooled = useful_delivery(base, (base, both), (
            ComparisonDelivery(1, b"u", (op(0), op(4))),), 10)
        self.assertEqual(separate, Delivery(90, 8, 1, 2, 1, 8, 10))
        self.assertEqual(pooled, Delivery(60, 8, 1, 1, 1, 8, 10))
        for gate in ("regular", "timely"):
            self.assertEqual(useful_delivery(base, (base, both), comparisons[:1], 10, **{gate: False}), Delivery())
        self.assertEqual(useful_delivery(base, (base, both), (replace(comparisons[0], quality=0),),
                                         10), Delivery())
        self.assertEqual(useful_delivery(base, (base,), (), 10), Delivery())

    def test_delivery_after_rewriting_migrated_head(self):
        # Installed weights from the migration replay fixture, followed by its regular edit.
        installed = with_words(Model(TINY), EMBED, (((0, 0), 0x3f800000),))
        installed = with_words(installed, NORM, (((1,), 0x40000000),))
        installed = with_words(installed, HEAD, (((0, 0), 0x40800000),))
        quarter = 0x3e800000
        final = with_words(installed, NORM, (((0,), quarter),))
        final = with_words(final, HEAD, (((0, 0), quarter),))
        ops = (Op(0, Region(TINY.ordinals[NORM], ((0, 1),)), (quarter,)),
               Op(0, Region(TINY.ordinals[HEAD], ((0, 1), (0, 1))), (quarter,)))
        self.assertEqual(scoring_coefficients(installed), 2)
        self.assertEqual(scoring_coefficients(final), 3)
        self.assertEqual(useful_delivery(installed, (installed, final), (ComparisonDelivery(1, b"u", ops),), 10),
                         Delivery(50, 8, 2, 1, 2, 8, 10))

    def test_weight_snapshot_delivery_for_head_embedding_and_expert(self):
        # The same model pair is checked by the Rust delivery regression.
        expert = "layers.1.mlp.experts.0."
        base = Model(TINY)
        for name, pos in ((NORM, (0,)), ("layers.1.post_attention_layernorm.weight", (0,)),
                          (expert + "gate_proj.weight", (0, 0)), (expert + "up_proj.weight", (0, 0))):
            base = with_words(base, name, ((pos, 0x3f800000),))
        cases = (
            (HEAD, None, (0x40000000, 0x3f800000, 0, 0x3fc00000),
             (0x40800000, 0x3f808000, 0x3b800000, 0x3fc00000)),
            (EMBED, None, (0x41800000, 0, 0, 0), (0x41800000, 0x3d000000, 0x3f800000, 0x80000000)),
            (expert + "down_proj.weight", 0, (0xc0000000, 0x3f800000, 0, 0),
             (0xc0000000, 0, 0xbf800000, 0)),
        )
        for name, _, before, _ in cases:
            base = with_words(base, name, (((0, col), word) for col, word in enumerate(before)))
        final, ops = base, []
        for name, slot, _, after in cases:
            final = with_words(final, name, (((0, col), word) for col, word in enumerate(after)))
            ops.append(Op(0, Region(TINY.ordinals[name], ((0, 1), (0, 4)), slot), after))
        self.assertEqual(scoring_coefficients(base), 5)
        self.assertEqual(scoring_coefficients(final), 5)
        for op, productive_words in zip(ops, (1, 1, 2), strict=True):
            with self.subTest(tensor=op.dst.resolve(TINY).name):
                counted = 4 * productive_words
                self.assertEqual(useful_delivery(base, (base, final), (ComparisonDelivery(1, b"u", (op,)),), 10),
                                 Delivery(100, counted, 1, 1, 1, counted, 10))
        self.assertEqual(useful_delivery(base, (base, final), (ComparisonDelivery(1, b"u", tuple(ops)),), 10),
                         Delivery(100, 16, 3, 1, 3, 16, 10))

    def test_enabled_and_draft_coefficients(self):
        cfg = PRODUCTION.configs[3]
        configs = (*PRODUCTION.configs[:3], replace(cfg, slots=(*cfg.slots, (32, False))), *PRODUCTION.configs[4:])
        profile = PRODUCTION.reconfigure(configs)
        base = with_words(Model(profile), EMBED, (((0, 0), 0x3f800000),))
        base = with_words(base, NORM, (((0,), 0x3f800000),))
        base = with_words(base, HEAD, (((0, 0), 0x3f800000),))
        self.assertEqual(scoring_coefficients(base), 2)
        final = base
        for slot in (0, 32):
            for part in ("gate", "up", "down"):
                name = f"layers.3.mlp.experts.{slot}.{part}_proj.weight"
                final = with_words(final, name, (((0, 0), 0x3f800000),))
        self.assertEqual(scoring_coefficients(final), 2)
        gain = "layers.3.post_attention_layernorm.weight"
        rounded = with_words(final, gain, (((0,), 0x36800000),))
        self.assertEqual(scoring_coefficients(rounded), 2)
        final = with_words(final, gain, (((0,), 0x37800000),))
        self.assertEqual(scoring_coefficients(final), 3)  # 24+ enabled inactive experts, plus gain
        router = "layers.3.mlp.gate.weight"
        final = with_words(final, router, (((0, 0), 0x3f800000), ((32, 0), 0x3f800000)))
        self.assertEqual(scoring_coefficients(final), 4)

    def test_packing_growth_forward_and_recovery(self):
        start, medium, huge = layouts()
        cases = (
            (start, 0, 1, 272179412334592, 720000000000000),
            (medium, 5, 8, 22763479443670272, 23040000000000000),
            (huge, 9, 23, 367369383862036480, 368640000000000000),
            (huge, 13, 389, 5889600296364235264, 5898240000000000000),
        )
        for profile, exponent, slots, expected, base in cases:
            cap = Capacity(exponent, exponent, exponent, exponent)
            panel, service = layout_prices(profile)
            self.assertEqual(score_limits(cap, cap, panel, service).slots, slots)
            self.assertEqual(work_charge([panel] * (slots + 1), profile.bounds[2]), (expected, expected))
            self.assertEqual(720000000000000 << exponent, base)
        start_panel, start_service = layout_prices(start)
        panel, service = layout_prices(huge)
        self.assertEqual(start_panel, 131437182843904)
        self.assertEqual(work_charge([start_panel] * 5, 4096)[0], 661583960730624)
        self.assertEqual(work_charge([start_panel] * 2, 4095)[0], 267271338457088)
        p = sum(i // 4 for i in range(1, 32768))
        s = sum(4 * min(512, i // 4) + i % 4 for i in range(1, 32768))
        self.assertEqual((p, s), (134201344, 65056768))
        self.assertEqual(Work(Model(huge)).cold, 5255972160524288)
        self.assertEqual(32767 * 16897805118 + 11 * (4176 * p + 33792 * s) + Work(Model(huge)).cold,
                         5840009595110594)
        self.assertEqual((panel, service), (15088062602465024, 5840009595110594))
        self.assertEqual(historical_service([Work(Model(start))] * 15 + [Work(Model(huge))], 15), service)
        self.assertEqual(historical_service([Work(Model(start))] * 16 + [Work(Model(huge))], 16), start_service)
        reserve = check_forward(panel, service, start_service, 36016135873782466, 12)
        self.assertEqual(reserve, 36016135873782466)
        with self.assertRaisesRegex(ValueError, "forward work"):
            check_forward(panel, service, start_service, reserve - 1, 12)
        with self.assertRaisesRegex(ValueError, "representation"):
            check_forward(panel, service, start_service, reserve, 12, text_bytes=3)
        cap = Capacity()
        self.assertEqual(score_limits(cap, cap, panel, service).block, reserve)
        self.assertEqual(score_limits(cap, cap, panel, service, reserve + 1).block, reserve + 1)
        self.assertEqual(score_limits(Capacity(12), Capacity(12), panel, service).slots, 194)
        self.assertEqual(2 * Work(Model(medium)).cold, 328472471240704)
        self.assertEqual(work_charge([panel] * 2, huge.bounds[2]), (35432006607805952,) * 2)
        self.assertEqual(edit_limits(Capacity(data=8)).cells, 274877906944)
        self.assertGreater(huge.bounds[0], edit_limits(Capacity(data=8)).cells)
        self.assertLessEqual(huge.bounds[0], edit_limits(Capacity(data=9)).cells)
        self.assertGreater(huge.bounds[2], edit_limits(Capacity(positions=7)).positions)
        self.assertLessEqual(huge.bounds[2], edit_limits(Capacity(positions=8)).positions)
        self.assertEqual((start.bounds[2] + huge.bounds[2] + 47,
                          work_charge([start_panel, panel], 4903634)[0]),
                         (4903634, 20484736700697344))
        total_cells = start.bounds[0] + huge.bounds[0]
        self.assertEqual((total_cells, 4 * total_cells), (321309317854, 1285237271416))
        grow_ops = 1 + 17 + 29 + 46 + 2 * 34 + 7 * 12 + 43 * 256 + 11008 + 29
        self.assertEqual(grow_ops, 22290)
        self.assertLessEqual(grow_ops + 63105, edit_limits(Capacity(registrations=9)).operations)
        self.assertEqual((Fraction("525.25") * POINT + start.bounds[0] // 1281) // 4295, 525246100)
        limits = score_limits(cap, cap, panel, service)
        regular = work_charge([panel, panel], huge.bounds[2])[0]
        self.assertEqual(check_work_limits(limits, [panel, panel], huge.bounds[2], (reserve - regular,)),
                         (regular, reserve))
        with self.assertRaisesRegex(ValueError, "score budget"):
            check_work_limits(limits, [panel, panel], huge.bounds[2], (reserve - regular + 1,))
        self.assertEqual(check_work_limits(limits, (), 0, (panel, panel), other_positions=1),
                         (0, 2 * panel + POSITION_WORK))

    def test_dense_delivery_vectors(self):
        start, _, huge = layouts()
        for profile, exponent, data_points, position_points, heights in (
                (start, 1, 1045126336, 539688960, (33, 17, 64, 32)),
                (huge, 9, 2447865718, 1224063488, (15, 8, 29, 15)),
                (huge, 10, 1223932859, 612031744, (29, 15, 57, 29))):
            draft = [t for t in profile.tensors() if t.name.startswith("mtp.")]
            words = profile.bounds[0] - sum(prod(t.shape) for t in draft)
            chunks = profile.bounds[2] - sum(t.count for t in draft)
            self.assertEqual((words, chunks), (522563168, 8235) if profile == start else (313326811966, 4781498))
            _, d, p, _ = Delivery(data=4 * words, positions=chunks).points(PARENT, Capacity(data=exponent, positions=exponent))
            self.assertEqual((d, p), (data_points, position_points))
            self.assertEqual(tuple((n * POINT + points - 1) // points for points in (d, p) for n in (8, 4)),
                             heights)

    def test_chaining_cost_vectors(self):
        work = Work(Model(PRODUCTION))
        self.assertEqual(tuple(work.prefix(n) for n in (160, 2048, 256, 8256)),
                         (33728728320, 440682823680, 54022883328, 1811370734080))
        self.assertEqual(work.packed_bytes, 607627264)
        self.assertEqual(tuple((n + 31) // 32 for n in (940, 60, 512, 32)), (30, 2, 16, 1))
        self.assertEqual(2 * work.check_endpoint(), 9745555992576)
        self.assertEqual(8 * work.check_endpoint(), 38982223970304)
        self.assertEqual(sum((2, 1, 101802, 1, 1, 1, 32989, 3667, 2, 70984)), 209450)
        package = 209450 + 2199737025
        self.assertEqual((package, (package + (1 << 20) - 1) >> 20), (2199946475, 2099))
        self.assertEqual((4*1544, 4*70984 + len(varint(4*1544))), (6176, 283938))
        self.assertEqual((32*1544, 32*70984 + len(varint(32*1544))), (49408, 2271491))
        for e, entries, body, payload, rows in (
                (0, 8, 65, 4, 1544),
                (6, 512, 2144, 256, 98816),
                (12, 32768, 135200, 16384, 6324224)):
            cap = Capacity(e, e, e, e)
            self.assertEqual(8 << e, entries)
            self.assertEqual((byte_limits(cap, (e, e))[0] >> 20, edit_limits(cap).payload >> 30), (body, payload))
            self.assertEqual(score_limits(cap, cap, *layout_prices(PRODUCTION)).slots * 1544, rows)

    def test_edit_representation_vectors(self):
        samples = ((2678, 98144, 2199737025), (8065, 296209, 40091805241),
                   (63105, 2354706, 1283039656447))
        for profile, expected in zip(layouts(), samples, strict=True):
            count = declaration = payload = 0
            for tensor in profile.tensors():
                router = ".mlp.gate." in tensor.name
                regions = tensor.shape[0] if router else 1
                cells = prod(tensor.shape) // regions
                slot = 0 if router or ".mlp.experts." in tensor.name else None
                region_bytes = len(Region(0, ((0, 1),) * len(tensor.shape), slot).encode())
                count += regions
                declaration += regions * (9 + region_bytes)
                payload += regions * (1 + region_bytes + len(varint(cells)) + 4 * cells)
            self.assertEqual((count, 12 + len(varint(count)) + declaration, 51 + len(varint(count)) + payload),
                             expected)
        recipe = V1 + string("a") + seq(()) + seq(()) + string("none") + blob(b"") + Z + u8(0) + string("b")
        op = Op(0, Region(PRODUCTION.ordinals["norm.weight"], ((0, 1),)), (0x3f800000,))
        self.assertEqual((len(recipe), len(b"".join(op.parts(b"\x02\x00"))), len(Edit(0, (op,), recipe).payload())),
                         (47, 24, 76))
        shortest = min(4*t.length(t.count - 1) for t in PRODUCTION.tensors(routed=False)
                       if len(t.shape) == 1 and ".mlp.gate." not in t.name)
        self.assertEqual(shortest * 2, 24)
        m, n, rank = 4096, 2048, 2
        self.assertEqual(((m + n) * rank, 4 * ((m + n)*rank + 1), 4*m*n, m*n*rank, m*n//65536),
                         (12288, 49156, 33554432, 16777216, 128))
