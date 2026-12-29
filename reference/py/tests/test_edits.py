from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase

from reference.py.nacre_ref.edits import (
    ADD_LAYER, ALLOCATE, CLEAR, ENABLE, GROW, RELEASE, WIDEN,
    Capacity, Change, Edit, Op, _limits, _remap, check_selected_openings, credit, declaration_info,
    fixture, footprint, prune_gain, read_declaration, useful_changes,
)
from reference.py.nacre_ref.model import EMBED, HEAD, MAX_U32, MAX_U64, NORM, PRODUCTION, TINY, V, Config, Model, Region
from reference.py.nacre_ref.nbe import H, Reader, V1, V2, Z, blob, seq, string, u8, u32, u64
from reference.py.nacre_ref.parameters import document, rows
from reference.py.nacre_ref.scorer import Production, active_nonzero, delivery_score
from reference.py.tests.test_model import uniform_production

UNIT, HALF, NEG_HALF, MINUS_ZERO = 0x3f800000, 0x3f000000, 0xbf000000, 0x80000000
RECIPE = fixture(0).recipe


def words_model(profile, writes):
    fields = {}
    for name, coord, value in writes:
        i = profile.ordinals[name]
        t = profile.layout[i]
        j, offset = t.address(coord)
        field = fields.setdefault((i, j), bytearray(4 * t.length(j)))
        field[4 * offset:4 * offset + 4] = u32(value)
    return Model(profile, {key: bytes(raw) for key, raw in fields.items() if any(raw)})


def get_word(model, name, coord):
    i = model.profile.ordinals[name]
    j, offset = model.profile.layout[i].address(coord)
    return int.from_bytes(model.fields.get((i, j), b"")[4 * offset:4 * offset + 4], "little")


def cell(profile, name, *coord, slot=None):
    return Region(profile.ordinals[name], tuple((i, i + 1) for i in coord), slot)


def preserving_edit(profile, change, writes=None, kind=0):
    grown = change.transform(profile)
    ops = writes if writes is not None else (Op(0, cell(grown, EMBED, V - 1, 511), (MINUS_ZERO,)),)
    return Edit(kind, ops, RECIPE, change, version=V1)


def nonzero_model(profile=Config(e=8)):
    weights = [
        (EMBED, (0, 0), HALF), (EMBED, (0, 70), UNIT), (EMBED, (1, 0), UNIT),
        (EMBED, (1, 1), NEG_HALF), (EMBED, (1, 70), HALF),
        (NORM, (0,), UNIT), (NORM, (1,), UNIT), (NORM, (70,), UNIT),
        (HEAD, (0, 0), HALF), (HEAD, (1, 1), HALF), (HEAD, (32, 70), NEG_HALF),
        ("layers.0.input_layernorm.weight", (0,), HALF),
        ("layers.0.hc_attn_base", (5,), HALF), ("layers.0.hc_attn_scale", (2,), HALF),
        ("layers.0.hc_attn_fn", (10, 512), HALF), ("layers.0.hc_attn_fn", (19, 1024), NEG_HALF),
        ("layers.0.self_attn.o_proj.weight", (0, 65), HALF),
        ("layers.0.self_attn.o_norm.weight", (1,), HALF),
        ("layers.0.self_attn.g_a_proj.weight", (1, 0), HALF),
        ("layers.0.self_attn.g_b_proj.weight", (65, 1), HALF),
        ("layers.0.self_attn.f_a_proj.weight", (1, 0), NEG_HALF),
        ("layers.0.self_attn.f_b_proj.weight", (65, 1), HALF),
        ("layers.0.self_attn.dt_bias", (65,), HALF), ("layers.0.self_attn.A_log", (1,), HALF),
        ("layers.0.self_attn.b_proj.weight", (1, 0), HALF),
        ("mtp.hnorm.weight", (0,), HALF), ("mtp.enorm.weight", (1,), UNIT),
        ("mtp.eh_proj.weight", (0, 512), HALF), ("mtp.eh_proj.weight", (1, 1), UNIT),
        ("mtp.eh_proj.weight", (2, 1023), MINUS_ZERO),
        ("mtp.shared_head.norm.weight", (0,), HALF), ("mtp.shared_head.norm.weight", (1,), HALF),
    ]
    for letter in "qkv":
        weights.extend([(f"layers.0.self_attn.{letter}_proj.weight", (65, 0), HALF),
                        (f"layers.0.self_attn.{letter}_conv1d.weight", (65, 0, 2), HALF),
                        (f"layers.0.self_attn.{letter}_conv1d.weight", (65, 0, 3), UNIT)])
    for prefix in ("layers.3.", "mtp."):
        weights.extend((prefix + suffix, coords, raw) for suffix, coords, raw in (
            ("input_layernorm.weight", (0,), HALF), ("post_attention_layernorm.weight", (1,), HALF),
            ("self_attn.q_a_proj.weight", (65, 0), HALF), ("self_attn.q_a_layernorm.weight", (65,), HALF),
            ("self_attn.kv_a_proj_with_mqa.weight", (65, 0), HALF),
            ("self_attn.kv_a_layernorm.weight", (65,), HALF),
            ("self_attn.q_b_proj.weight", (129, 65), HALF),
            ("self_attn.kv_b_proj.weight", (257, 65), HALF), ("self_attn.kv_b_proj.weight", (385, 65), HALF),
            ("self_attn.o_proj.weight", (1, 129), HALF),
            ("self_attn.indexer.wq_b.weight", (65, 65), HALF),
            ("self_attn.indexer.wk.weight", (1, 0), HALF), ("self_attn.indexer.k_norm.weight", (1,), HALF),
            ("self_attn.indexer.k_norm.bias", (1,), HALF), ("self_attn.indexer.weights_proj.weight", (1, 0), HALF),
            ("self_attn.indexer.index_kpool_compress_gate", (1, 0), HALF),
            ("self_attn.indexer.index_kpool_compress_ape", (2, 1), NEG_HALF),
            ("mlp.gate.weight", (7, 1), HALF), ("mlp.gate.e_score_correction_bias", (7,), HALF),
            ("mlp.experts.7.gate_proj.weight", (35, 1), HALF),
            ("mlp.experts.7.up_proj.weight", (35, 1), HALF),
            ("mlp.experts.7.down_proj.weight", (1, 35), HALF),
        ))
    return words_model(profile, weights)


def predictions(model, tokens=(0, 1, 0, 1, 0)):
    session = Production(model).session()
    main, draft = [], []
    for token, other in zip(tokens, tokens[1:]):
        main.append(session.step(token).logits)
        draft.append(session.draft(other).logits)
    return main, draft


class ProductionEdits(TestCase):
    def test_growth_all_axes_preserve_main_and_draft(self):
        model = nonzero_model()
        baseline = predictions(model)
        self.assertNotEqual(baseline[0][0], baseline[0][1])
        self.assertTrue(baseline[1][0])
        self.assertNotEqual(baseline[1][0], baseline[1][2])
        initial = model.profile
        h_step = Change(GROW, None, 768, 0)
        h_profile = h_step.transform(initial)
        staged = _remap(model, h_profile, h_step)
        high = words_model(h_profile, [(EMBED, (0, 600), HALF), (HEAD, (0, 600), HALF),
                                       (NORM, (600,), HALF)])
        # Merge the fixture's old norm words with its new upper-band gain.
        index = h_profile.ordinals[NORM]
        both = bytearray(staged[index, 0])
        both[2400:2404] = u32(HALF)
        mixed = Model(h_profile, {**staged, **high.fields, (index, 0): bytes(both)})
        mixed_expected = predictions(mixed)
        self.assertNotEqual(mixed_expected[0], baseline[0])

        axes = [(0, None, 768), (1, 0, 768), (1, 3, 768), (1, -1, 768),
                (2, 0, 9), (3, 0, 128)]
        for owner in (3, -1):
            axes.extend((axis, owner, to) for axis, to in ((4, 5), (5, 192), (6, 192), (7, 320),
                                                          (8, 192), (9, 5), (10, 128)))
        for axis, owner, to in axes:
            with self.subTest(axis=axis, owner=owner, to=to):
                old, expected = (mixed, mixed_expected) if axis == 1 else (model, baseline)
                step = Change(GROW, owner, to, axis)
                edit = preserving_edit(old.profile, step)
                decoded = Edit.decode(edit.payload())
                child, charge = decoded.apply(old, 37, edit.declaration(37))
                snapshot = Model(child.profile, _remap(old, child.profile, step))
                self.assertEqual(predictions(snapshot), expected)
                self.assertEqual(predictions(child), expected)
                self.assertEqual(get_word(child, EMBED, (V - 1, 511)), MINUS_ZERO)
                self.assertGreater(charge["structural_cells"], 0)
                if axis == 3:
                    self.assertEqual(get_word(child, "layers.0.self_attn.q_conv1d.weight", (129, 0, 3)), UNIT)
                if axis == 5:
                    prefix = "mtp." if owner == -1 else "layers.3."
                    self.assertEqual(get_word(child, prefix + "self_attn.kv_b_proj.weight", (513, 65)), HALF)
                if axis == 1 and owner == -1:
                    self.assertEqual(get_word(child, "mtp.eh_proj.weight", (2, 1279)), MINUS_ZERO)

    def test_growth_footprints_and_capacity(self):
        p = PRODUCTION
        mixed = p.grow(0, None, 768)
        big = uniform_production(2048, 45, 6144, 896, 32, (32, 128), (16, 256, 256, 768, 512, 8, 128))
        large_caps = SimpleNamespace(positions=4096, raw=2**32, work=10**16)
        for old, change, expected in (
            (p, Change(GROW, None, 768, 0), (1212, 317199360)),
            (mixed, Change(GROW, 4, 768, 1), (629, 271861760)),
            (mixed, Change(GROW, 3, 768, 1), (616, 265943040)),
            (mixed, Change(GROW, -1, 768, 1), (633, 271791104)),
            (p, Change(ADD_LAYER), (434, 109034104)),
            (p, Change(ALLOCATE, 3, 288), (15, 4 * (3 * 512 * 512 + 65 * 513))),
            (p, Change(WIDEN, 4, 528), (496, 4 * 3 * 33 * 512 * (512 + 528))),
            (p, Change(WIDEN, 0, 1552), (40, 18972672)),
        ):
            with self.subTest(change=change):
                # The required write lands in the already charged resized or new norm.
                new = change.transform(old)
                if change.tag == ADD_LAYER:
                    destination = cell(new, "layers.16.input_layernorm.weight", 0)
                elif change.tag == ALLOCATE:
                    destination = cell(new, "layers.3.mlp.gate.weight", 32, 0, slot=288)
                elif change.tag == WIDEN:
                    prefix = f"layers.{change.layer}.mlp."
                    prefix += "" if change.layer == 0 else "shared_experts."
                    destination = cell(new, prefix + "gate_proj.weight", 0, 0)
                elif change.axis == 0:
                    destination = cell(new, NORM, 0)
                else:
                    owner = "mtp." if change.layer == -1 else f"layers.{change.layer}."
                    destination = cell(new, owner + "input_layernorm.weight", 0)
                edit = preserving_edit(old, change, (Op(0, destination, (UNIT,)),))
                _, charge = footprint(edit.declaration(2), old, 2)
                self.assertEqual((charge["positions"], charge["raw_bytes"]), expected)
                self.assertEqual(charge["Cfg"], 1)
                if change.tag == GROW and change.axis == 0:
                    self.assertEqual(charge["structural_cells"], 79298816)
                    self.assertTrue(all(d["chunk"] >= 1210 for d in charge["D"]
                                        if d["name"] in (HEAD, EMBED)))
                if change.tag == ADD_LAYER:
                    self.assertEqual(charge["structural_cells"], 27258526)
        step = Change(GROW, 4, 128, 3)
        small_c = big.reconfigure(replace(b, attention=(32, 64)) if i == 4 else b
                                  for i, b in enumerate(big.configs))
        edit = preserving_edit(small_c, step)
        with self.assertRaisesRegex(ValueError, "forward"):
            footprint(edit.declaration(2), small_c, 2)
        touched = cell(big, "layers.4.self_attn.q_proj.weight", 0, 0)
        edit = replace(edit, operations=(Op(0, touched, (UNIT,)),))
        _, charge = footprint(edit.declaration(2), small_c, 2, caps=large_caps)
        self.assertEqual((charge["positions"], charge["raw_bytes"]), (542, 210035456))
        global_wide = big.grow(0, None, 2304).grow(0, None, 2560)
        for width, expected in ((1792, (3303, 1622046720)),
                                (2048, (3769, 1838319616)),
                                (2304, (4130, 2054592512))):
            blocks = list(global_wide.configs)
            blocks[4] = replace(blocks[4], h=width)
            p_old = global_wide.reconfigure(blocks)
            change = Change(GROW, 4, width + 256, 1)
            p_new = change.transform(p_old)
            op = Op(0, cell(p_new, "layers.4.input_layernorm.weight", 0), (UNIT,))
            decl = preserving_edit(p_old, change, (op,)).declaration(2)
            if width == 2304:
                with self.assertRaisesRegex(ValueError, "positions"):
                    footprint(decl, p_old, 2, caps=large_caps)
            _, charge = footprint(decl, p_old, 2, caps=SimpleNamespace(positions=4200, raw=2**32, work=10**16))
            self.assertEqual((charge["positions"], charge["raw_bytes"]), expected)

    def test_grow_rejections_and_locks(self):
        p = Config(e=8)
        model = Model(p)
        for step in (Change(GROW, None, 768, 11), Change(GROW, 0, 768, 0),
                     Change(GROW, None, 1024, 0), Change(GROW, None, 512, 0),
                     Change(GROW, None, 513, 0), Change(GROW, None, 9, 2),
                     Change(GROW, -1, 9, 2), Change(GROW, 3, 128, 3),
                     Change(GROW, 0, 5, 4), Change(GROW, 16, 9, 2),
                     Change(GROW, 0, 768, 1), Change(GROW, 3, 160, 5),
                     Change(GROW, 3, 1088, 5)):
            with self.subTest(step=step), self.assertRaises(ValueError):
                step.transform(p, V1)
        with self.assertRaises(ValueError):
            Change(GROW, None, 768, 0).transform(TINY)
        step = Change(GROW, None, 768, 0)
        edit = preserving_edit(p, step)
        region = edit.operations[0].dst
        for bad in (replace(edit, operations=()), replace(edit, kind=3), replace(edit, kind=2),
                    replace(edit, operations=(Op(0, region, (0,)),)),
                    replace(edit, operations=edit.operations * 2)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bad.apply(model, 0, bad.declaration(0))
        with self.assertRaisesRegex(ValueError, "stale layout"):
            footprint(edit.declaration(1), p, 0)
        with self.assertRaisesRegex(ValueError, "Grow selector"):
            footprint(edit.declaration(0), p, 0, edit_selector=2)
        for ops in ((edit.operations[0].encode(V1), step.operation()), (step.operation(), step.operation())):
            with self.assertRaisesRegex(ValueError, "structure first"):
                Edit.decode(V1 + u8(0) + seq(ops) + RECIPE)
        with self.assertRaisesRegex(ValueError, "positions"):
            footprint(edit.declaration(0), p, 0, caps=SimpleNamespace(positions=1211, raw=2**32, work=10**15))
        with self.assertRaisesRegex(ValueError, "chunk bytes"):
            footprint(edit.declaration(0), p, 0, caps=SimpleNamespace(positions=4096, raw=1, work=10**15))
        with self.assertRaisesRegex(ValueError, "forward"):
            footprint(edit.declaration(0), p, 0, historical_jobs=(720000000000000,))
        with self.assertRaisesRegex(ValueError, "forward"):
            footprint(edit.declaration(0), p, 0, caps=SimpleNamespace(
                positions=4096, raw=2**32, work=10**15, text_bytes=3))
        too_wide = preserving_edit(p, Change(WIDEN, 4, 1048576))
        with self.assertRaisesRegex(ValueError, "structural cells"):
            footprint(too_wide.declaration(0), p, 0)
        first = Edit(0, (Op(0, cell(p, NORM, 0), (UNIT,)),), RECIPE)
        lock, _ = footprint(first.declaration(0), p, 0)
        other, _ = footprint(edit.declaration(0), p, 0)
        self.assertTrue(lock.conflicts(other))
        with self.assertRaisesRegex(ValueError, "stale dependency"):
            edit.apply(model, 0, edit.declaration(0), prior=(lock,))
        target = step.transform(p)
        merge = replace(edit, kind=3, operations=edit.operations + (Op(0, cell(target, NORM, 512), (UNIT,)),))
        child, _ = merge.apply(model, 0, merge.declaration(0))
        self.assertEqual(get_word(child, NORM, (512,)), UNIT)
        # Copy reads the initialized snapshot, including newly allocated coordinates.
        source = cell(target, NORM, 512)
        copying = replace(edit, operations=edit.operations + (Op(2, cell(target, NORM, 1), src=source),
                                                             Op(0, source, (UNIT,))))
        child, charge = copying.apply(model, 0, copying.declaration(0))
        self.assertEqual(get_word(child, NORM, (1,)), 0)
        self.assertEqual(charge["R"][0]["raw_bytes"], 3072)
        self.assertEqual(model.id, Model(p).id)

    def test_slot_widen_append_and_prune(self):
        p = Config(e=9)
        old = nonzero_model(p)
        expect = predictions(old)
        for step in (Change(ALLOCATE, None, 288), Change(WIDEN, 0, 1552),
                     Change(WIDEN, 3, 528), Change(WIDEN, None, 528), Change(ADD_LAYER)):
            with self.subTest(step=step):
                edit = preserving_edit(p, step)
                child, _ = edit.apply(old, 0, edit.declaration(0))
                self.assertEqual(predictions(child), expect)
        release = Edit(4, (), RECIPE, Change(RELEASE, 3, 8))
        child, charge = release.apply(old, 0, release.declaration(0))
        self.assertEqual(old.size - child.size, 786945)
        self.assertEqual(charge["structural_cells"], 786945)
        self.assertEqual(credit(old.size, child.size), (614, child.size))
        self.assertEqual(prune_gain(old.size, child.size, old.size, 3681), (4295, 614, child.size))
        self.assertEqual(prune_gain(old.size, child.size, old.size, 0), (614, 614, child.size))
        with self.assertRaises(ValueError):
            prune_gain(old.size, child.size, old.size, -1)
        with self.assertRaises(ValueError):
            prune_gain(old.size, child.size, child.size, 0)
        with self.assertRaises(ValueError):
            release.apply(child, 0, release.declaration(0))
        enable = Edit(0, (), RECIPE, Change(ENABLE, 3, 7))
        with self.assertRaises(ValueError):
            enable.apply(old, 0, enable.declaration(0))
        with self.assertRaises(ValueError):
            Change(CLEAR, 0).transform(p)

    def test_numeric_slot_moves_and_bypass_flags(self):
        p = Config(e=8)
        blocks = list(p.configs)
        blocks[3] = replace(blocks[3], slots=tuple((slot, True) for slot in (0, 1, 2, 3, 4, 5, 256, 288)))
        p = p.reconfigure(blocks)
        name = "layers.3.mlp.gate.weight"
        old = words_model(p, [(name, (6, 100), UNIT), (name, (7, 300), MINUS_ZERO)])
        allocate = preserving_edit(p, Change(ALLOCATE, 3, 255))
        child, _ = allocate.apply(old, 0, allocate.declaration(0))
        self.assertEqual(child.profile.configs[3].slots[-3:], ((255, False), (256, True), (288, True)))
        self.assertEqual(get_word(child, name, (6, 100)), 0)
        self.assertEqual(get_word(child, name, (7, 100)), UNIT)
        self.assertEqual(get_word(child, name, (8, 300)), MINUS_ZERO)
        self.assertEqual(cell(child.profile, name, 7, 100, slot=256).resolve(child.profile).name, name)
        with self.assertRaisesRegex(ValueError, "router row"):
            cell(child.profile, name, 6, 100, slot=256).resolve(child.profile)
        release = Edit(4, (), RECIPE, Change(RELEASE, 3, 255))
        released, _ = release.apply(child, 0, release.declaration(0))
        self.assertEqual(get_word(released, name, (6, 100)), UNIT)
        self.assertEqual(get_word(released, name, (7, 300)), MINUS_ZERO)
        enable = Edit(0, (), RECIPE, Change(ENABLE, 3, 255))
        enabled, charge = enable.apply(child, 0, enable.declaration(0))
        self.assertEqual(enabled.profile.configs[3].slots[6], (255, True))
        self.assertEqual((charge["positions"], charge["raw_bytes"], charge["structural_cells"]), (1, 0, 0))

        add = preserving_edit(p, Change(ADD_LAYER))
        appended, _ = add.apply(old, 0, add.declaration(0))
        profile = Model.inventory(old.manifest)[0]
        self.assertEqual(appended.profile.config(), add.change.transform(profile).config())
        self.assertEqual(len(appended.profile.configs[16].slots), 32)
        self.assertTrue(appended.profile.configs[16].bypass)
        clear = Edit(0, (), RECIPE, Change(CLEAR, 16))
        activated, charge = clear.apply(appended, 0, clear.declaration(0))
        self.assertFalse(activated.profile.configs[16].bypass)
        self.assertEqual((charge["positions"], charge["raw_bytes"], charge["structural_cells"]), (1, 0, 0))


class D21Edits(TestCase):
    directory = Path(__file__).parent / "fixtures" / "format2"

    def wire(self, name):
        return (self.directory / f"d21.{name}.nbe").read_bytes()

    def fixture_parent(self):
        p, _ = Model.inventory((self.directory / "before.manifest.nbe").read_bytes())
        root = Model.three_unit(p)
        edit = Edit.decode(self.wire("prepare.payload"))
        declared = self.wire("prepare.declaration")
        live, _ = edit.apply(root, 41, declared, edit_selector=4)
        return root, live, footprint(declared, p, 41)[0]

    def test_batch_direct_scatter_matches_stepwise_and_preserves_neutral_forward(self):
        _, parent, _ = self.fixture_parent()
        edit = Edit.decode(self.wire("batch.payload"))
        self.assertEqual(edit.declaration(42), self.wire("batch.declaration"))
        stepwise = parent
        neutral = None
        for change in edit.changes:
            if change.tag == ENABLE and neutral is None:
                neutral = stepwise
            p = change.transform(stepwise.profile)
            stepwise = Model(p, _remap(stepwise, p))
        self.assertEqual(predictions(neutral), predictions(parent))
        self.assertEqual(stepwise.fields, _remap(parent, stepwise.profile))
        after, charge = edit.apply(parent, 42, self.wire("batch.declaration"))
        self.assertEqual(after.manifest, self.wire("batch.manifest"))
        self.assertEqual((charge["Cfg"], charge["structural_cells"], charge["positions"], charge["raw_bytes"]),
                         (6, 311272452, 4873, 1312476288))
        self.assertEqual(charge["R"], [dict(tensor=after.profile.ordinals[NORM], name=NORM, chunk=0, raw_bytes=4096)])
        self.assertEqual(get_word(after, NORM, (512,)), UNIT)
        self.assertEqual(get_word(after, NORM, (1,)), 0)
        self.assertEqual(get_word(after, "layers.0.self_attn.q_conv1d.weight", (129, 0, 3)), UNIT)
        self.assertEqual(get_word(after, "mtp.eh_proj.weight", (2, 1535)), MINUS_ZERO)
        self.assertEqual(get_word(after, "layers.3.mlp.gate.weight", (7, 100)), 0x3e000000)
        self.assertEqual(after.profile.configs[3].slots[-1], (MAX_U32, True))
        self.assertTrue(after.profile.configs[16].bypass)
        self.assertFalse(after.profile.configs[17].bypass)

    def test_release_batch_credit_and_no_flag_or_shape_cancellation(self):
        old = Model.three_unit(PRODUCTION)
        releases = tuple(Change(RELEASE, 3, i) for i in range(25, 32))
        edit = Edit(4, (), RECIPE, changes=releases)
        child, charge = edit.apply(old, 0, edit.declaration(0))
        self.assertEqual((old.size - child.size, charge["Cfg"], charge["structural_cells"]), (5508615, 1, 5508615))
        self.assertEqual(prune_gain(old.size, child.size, old.size, 0), (4300, 4300, child.size))
        self.assertEqual(credit(child.size, child.size), (0, child.size))
        for changes in (releases + (Change(ENABLE, 3, 25),), releases + releases[:1],
                        (Change(ENABLE, 3, 255), Change(ALLOCATE, 3, 255)),
                        (Change(ALLOCATE, 3, 255), Change(ENABLE, 3, 255), Change(ENABLE, 3, 255))):
            bad = Edit(4, (), RECIPE, changes=changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                footprint(bad.declaration(0), old.profile, 0)
        with self.assertRaisesRegex(ValueError, "positions"):
            footprint(edit.declaration(0), old.profile, 0, caps=SimpleNamespace(positions=0))

    def test_same_trial_disjoint_structure_shifts_and_rebinds_ordinals(self):
        p = Config(e=8)
        old = Model(p)
        insert = Change(ALLOCATE, 3, 255)
        p_first = insert.transform(p)
        write = Op(0, cell(p_first, "layers.3.input_layernorm.weight", 0), (UNIT,))
        first = Edit(0, (write,), RECIPE, changes=(insert,))
        first_locks, _ = footprint(first.declaration(0), p, 0)
        live, _ = first.apply(old, 0, first.declaration(0))

        widen = Change(WIDEN, 4, 528)
        name = "layers.4.input_layernorm.weight"
        second = Edit(0, (Op(0, cell(widen.transform(p), name, 0), (HALF,)),), RECIPE, changes=(widen,))
        declaration = second.declaration(0)
        second_locks, _ = footprint(declaration, p, 0)
        self.assertFalse(first_locks.conflicts(second_locks))
        self.assertFalse(second_locks.conflicts(first_locks))
        final, charge = second.apply(live, 0, declaration, anchor=p, prior=(first_locks,))
        self.assertEqual(final.profile.ordinals[name], p.ordinals[name] + 3)
        self.assertEqual(get_word(final, name, (0,)), HALF)
        self.assertEqual(next(d["tensor"] for d in charge["D"] if d["name"] == name), final.profile.ordinals[name])
        self.assertEqual(second.declaration(0), declaration)
        with self.assertRaisesRegex(ValueError, "stale layout"):
            second.apply(live, 0, declaration, anchor=p, intervening=(first_locks,))
        with self.assertRaisesRegex(ValueError, "stale layout"):
            second.apply(live, 0, declaration, anchor=p)

    def test_rebase_uses_live_bits_and_never_waives_same_trial_dependencies(self):
        old, live, access = self.fixture_parent()
        p = old.profile
        data, declaration = self.wire("rebase.payload"), self.wire("rebase.declaration")
        self.assertEqual(declaration_info(declaration), (1, False))
        reader = Reader(declaration + b"\x00")
        self.assertEqual(read_declaration(reader, expected_version=V2), declaration)
        self.assertEqual(reader.take(1), b"\x00")
        with self.assertRaisesRegex(ValueError, "rank"):
            Edit.decode(data)
        edit = Edit.decode(data, capacity_exponent=MAX_U64)
        self.assertEqual(edit.payload(capacity_exponent=1), data)
        self.assertTrue(edit.rebase)
        after, charge = edit.apply(live, 41, declaration, anchor=p, intervening=(access,), capacity_exponent=1)
        self.assertEqual((get_word(after, HEAD, (0, 0)), charge["products"]), (0x3f400000, 65))
        clean = Edit(2, (Op(0, edit.operations[0].dst, (0x3f400000,)),), RECIPE)
        self.assertEqual(clean.apply(live, 42, clean.declaration(42))[0].id, after.id)
        self.assertNotEqual(edit.apply(old, 41, declaration, capacity_exponent=1)[0].id, after.id)
        with self.assertRaisesRegex(ValueError, "stale dependency"):
            edit.apply(live, 41, declaration, anchor=p, prior=(access,), capacity_exponent=1)
        strict = replace(edit, rebase=False)
        self.assertEqual(strict.payload(capacity_exponent=1), self.wire("strict.payload"))
        self.assertEqual(strict.declaration(41), self.wire("strict.declaration"))
        with self.assertRaisesRegex(ValueError, "stale dependency"):
            strict.apply(live, 41, strict.declaration(41), anchor=p, intervening=(access,), capacity_exponent=1)
        with self.assertRaisesRegex(ValueError, "declaration mismatch"):
            edit.apply(live, 41, strict.declaration(41), capacity_exponent=1)
        for operation in (Op(2, edit.operations[0].dst, src=cell(p, EMBED, 0, 0)), Op(3, edit.operations[0].dst)):
            denied = replace(edit, operations=(operation,))
            with self.assertRaisesRegex(ValueError, "rebase"):
                denied.apply(live, 41, denied.declaration(41))

    def test_wire_minimum_and_independent_caps(self):
        p = PRODUCTION
        recipe = V1 + string("x") + seq([])*2 + string("none") + blob(b"") + Z + u8(0) + string("x")
        op = Op(0, cell(p, NORM, 0), (UNIT,))
        edit = Edit(2, (op,), recipe)
        payload = edit.payload()
        declaration = edit.declaration(2**32 + 1)
        self.assertEqual((len(recipe), len(op.encode()), len(payload), len(declaration)), (47, 24, 76, 40))
        with self.assertRaisesRegex(ValueError, "stale layout"):
            footprint(declaration, p, 1)
        with self.assertRaisesRegex(ValueError, "payload bytes"):
            Edit.decode(payload, caps=SimpleNamespace(payload_bytes=75))
        self.assertEqual(Edit.decode(payload, caps=SimpleNamespace(payload_bytes=76)), edit)
        bigger = Edit(2, tuple(Op(0, cell(p, NORM, i), (UNIT,)) for i in range(300)), recipe)
        decoded = Edit.decode(bigger.payload())
        self.assertEqual(decoded, bigger)
        _, charge = footprint(bigger.declaration(0), p, 0)
        self.assertEqual((charge["cells"], charge["positions"]), (300, 1))
        stale = V2 + u8(0) + u64(1) + seq([]) + seq([u8(1) + op.dst.encode() + u64(0)])
        with self.assertRaisesRegex(ValueError, "stale height"):
            footprint(stale, p, 1)
        change = Change(GROW, None, 1024, 0)
        bad_order = V2 + u8(0) + u8(0) + seq([op.encode(), change.operation()]) + recipe
        with self.assertRaisesRegex(ValueError, "structure first"):
            Edit.decode(bad_order)
        with self.assertRaisesRegex(ValueError, "structure first"):
            Edit.decode(self.wire("late-structure.payload"))
        for suffix, settings in (("log/", Z), ("log/x", Z[:-1])):
            bad_recipe = V1 + string(suffix) + seq([])*2 + string("none") + blob(settings) + Z + u8(0) + string("x")
            with self.assertRaisesRegex(ValueError, "recipe log index"):
                Edit.decode(payload[:-len(recipe)] + bad_recipe)

    def test_local_forward_allowance_and_every_intermediate(self):
        p = Config(e=8)
        invalid = (Change(GROW, 0, 768, 1), Change(GROW, None, 1024, 0))
        edit = Edit(0, (Op(0, cell(p, NORM, 0), (UNIT,)),), RECIPE, changes=invalid)
        with self.assertRaisesRegex(ValueError, "local h growth"):
            footprint(edit.declaration(0), p, 0)
        changes = (Change(GROW, None, 1024, 0), Change(GROW, 0, 1024, 1))
        edit = replace(edit, changes=changes)
        with self.assertRaisesRegex(ValueError, "forward"):
            footprint(edit.declaration(0), p, 0, caps=SimpleNamespace(work=1))
        _, charge = footprint(edit.declaration(0), p, 0)
        self.assertEqual(charge["Cfg"], 2)

    def test_work_beyond_historical_position_and_product_limits(self):
        p = uniform_production(2048, 45, 6144, 896, 32, (32, 128), (16, 256, 256, 768, 512, 8, 128))
        p = p.grow(0, None, 2560).grow(1, 4, 2304)
        name = "layers.4.input_layernorm.weight"
        growth = Edit(0, (Op(0, cell(p, name, 0), (UNIT,)),), RECIPE, changes=(Change(GROW, 4, 2560, 1),))
        _, charge = footprint(growth.declaration(0), p, 0, capacity_exponent=4)
        self.assertEqual((charge["positions"], charge["raw_bytes"]), (4130, 2054592512))
        self.assertEqual(charge["uses"], 1)

        matrix = Region(0, ((0, 4096), (0, 4096)))
        factored = Op(1, matrix, (0,)*(4096*16), rank=16, right=(0,)*(4096*16), scale=UNIT)
        edit = Edit(1, (factored,), RECIPE)
        payload = edit.payload()
        decoded = Edit.decode(payload)
        self.assertEqual(decoded.operations[0].products, 268435456)
        pieces = (payload[i:i+127] for i in range(0, len(payload), 127))
        streamed = Edit.decode_parts(pieces, len(payload), expected_version=V2)
        self.assertEqual(streamed, decoded)
        self.assertEqual(streamed.payload(), payload)
        self.assertEqual((streamed.operations[0].right[16383], streamed.operations[0].right[16384]), (0, 0))
        legacy = V1 + u8(1) + seq([factored.encode(V1)]) + RECIPE
        with self.assertRaisesRegex(ValueError, "products"):
            Edit.decode(legacy)

    def test_tiny_keeps_format_one_and_fixed_attention_with_wider_intermediate(self):
        old = Model()
        change = Change(WIDEN, 0, 1048592)
        edit = Edit(0, (Op(0, cell(TINY, NORM, 0), (UNIT,)),), RECIPE, changes=(change,))
        child, _ = edit.apply(old, 0, edit.declaration(0), edit_selector=4)
        self.assertEqual(child.manifest[:2], V1)
        self.assertEqual(child.profile.configs[0].width, 1048592)
        self.assertEqual((child.profile.h, child.profile.b, child.profile.c), (16, 2, 8))
        p, _ = Model.inventory(child.manifest, V1, TINY.tag)
        self.assertEqual(p.config(), child.profile.config())
        with self.assertRaises(ValueError):
            Model.inventory(child.manifest, V1, TINY.tag, manifest_selector=3)
        a = old.release(u32(4) + u32(0), Z, 0)
        b = child.release(u32(4) + u32(0), bytes([1])*32, 1)
        patch, missing = child.patch(old, a, b)
        self.assertEqual(patch[:2], V1)
        self.assertEqual(old.install(patch, a, b, {d: V1 + blob(child.chunks[d]) for d in missing}).id, child.id)
        with self.assertRaisesRegex(ValueError, "Grow requires format 2"):
            Change(GROW, None, 768, 0).transform(TINY)


class D21bEdits(TestCase):
    directory = D21Edits.directory

    def wire(self, name):
        return (self.directory / f"d21b.{name}.nbe").read_bytes()

    def metadata(self):
        return json.loads((self.directory / "d21b.index.json").read_bytes())

    def opening(self, name, model, *, anchor=None, intervening=(), prior=()):
        data, declaration = self.wire(f"{name}.payload"), self.wire(f"{name}.declaration")
        edit = Edit.decode(data, edit_selector=5)
        p = model.profile if anchor is None else anchor
        access, _ = footprint(declaration, p, 100, edit_selector=5)
        child, charge = edit.apply(model, 100, declaration, anchor=anchor, intervening=intervening,
                                   prior=prior, edit_selector=5)
        return child, edit, access, charge

    def test_selected_openings_have_separate_cumulative_limits(self):
        p = Config(h=4096, f=2048)
        entries = [footprint(self.wire(f"registration-{i}.declaration"), p, 100) for i in (1, 2)]
        for locks, charge in entries:
            self.assertEqual((len(locks), charge["cells"], charge["positions"]), (72, 603979776, 9216))
        with self.assertRaisesRegex(ValueError, "selected cells"):
            check_selected_openings(entries, capacity=Capacity(score=3, positions=3, registration=3))
        selected = check_selected_openings(entries[1:])
        self.assertEqual(selected, self.metadata()["admission"]["each"])
        self.assertEqual(check_selected_openings(entries, capacity=Capacity(data=1)),
                         self.metadata()["admission"]["both_with_data_exponent_1"])
        with self.assertRaisesRegex(ValueError, "selected positions"):
            check_selected_openings(entries, capacity=Capacity(data=1), caps=SimpleNamespace(positions=16000))
        self.assertEqual(check_selected_openings(entries, capacity=Capacity(data=1, positions=1))["positions"], 18432)
        with self.assertRaisesRegex(ValueError, "selected conflict"):
            check_selected_openings(entries[:1] * 2)

    def test_independent_capacity_aliases_and_live_gross_charges(self):
        capacity = Capacity(score=3, data=1, positions=2, registration=4)
        limits = _limits(V2, 0, capacity)
        self.assertEqual(limits, dict(payload=8589934592, cells=2147483648, rank=128, products=8589934592,
                                      structural=4294967296, operations=1048576, uses=2097152,
                                      declaration=134217728, values=2147483648, positions=131072,
                                      raw=68719476736, work=5760000000000000))
        data = (self.directory / "d21.rebase.payload.nbe").read_bytes()
        edit = Edit.decode(data, capacity=capacity)
        self.assertEqual(edit.payload(capacity=capacity), data)
        with self.assertRaisesRegex(ValueError, "rank"):
            Edit.decode(data, capacity=Capacity(score=3, positions=2, registration=4))
        base = Model(Model.inventory(self.wire("anchor.manifest"))[0])
        prefix, _, access, gross = self.opening("first-scale", base)
        _, _, second, more = self.opening("padded", prefix, prior=(access,))
        totals = check_selected_openings(((access, gross), (second, more)))
        self.assertEqual([totals[k] for k in ("positions", "rank", "products", "values")], [3, 1, 64, 68])
        caps = SimpleNamespace(payload_budget=totals["payload_bytes"] - 1)
        with self.assertRaisesRegex(ValueError, "selected payload_bytes"):
            check_selected_openings(((access, gross), (second, more)), caps=caps)

    def test_draw_bound_opening_preserves_the_public_payload_and_live_application(self):
        first, other = (self.wire(f"{name}.reveal-core") for name in ("assigned", "other"))
        raw = self.wire("neutral.payload")
        self.assertEqual(len(first), 198)
        self.assertEqual(first[:122] + first[154:], other[:122] + other[154:])
        self.assertNotEqual(first[122:154], other[122:154])
        digest, length = first[154:186], int.from_bytes(first[186:194], "little")
        self.assertEqual(digest, H("edit-payload", raw))
        self.assertEqual(length, len(raw))
        edit = Edit.decode(raw, expected_payload_id=digest, expected_length=length)
        self.assertEqual(edit.payload_id(), digest)
        streamed = Edit.decode_parts((raw[i:i+7] for i in range(0, length, 7)), length, expected_payload_id=digest)
        self.assertEqual(streamed.payload(), raw)
        with self.assertRaisesRegex(ValueError, "payload ID"):
            Edit.decode_parts((raw,), length, expected_payload_id=first[122:154])
        with self.assertRaisesRegex(ValueError, "payload ID"):
            Edit.decode(raw, expected_payload_id=Z)
        with self.assertRaisesRegex(ValueError, "payload length"):
            Edit.decode(raw, expected_length=length + 1)
        with self.assertRaisesRegex(ValueError, "rebase structure"):
            Edit.decode(raw, edit_selector=4)

    def test_signed_neutral_append_crosses_only_unrelated_writes_and_undoes(self):
        base = Model.three_unit(Model.inventory(self.wire("anchor.manifest"))[0])
        m101, _, first, _ = self.opening("height101", base)
        parent, _, second, _ = self.opening("height117", m101)
        history = (first, second)
        final, edit, access, charge = self.opening("neutral", parent, anchor=base.profile, intervening=history)
        self.assertEqual(final.manifest, self.wire("neutral.manifest"))
        self.assertLess(Production(final).score([0, 0], 1), Production(parent).score([0, 0], 1))
        name = "layers.0.self_attn.q_proj.weight"
        self.assertEqual([get_word(final, name, (i, 0)) for i in (63, 64, 128, 129)],
                         [UNIT, 0x3e800000, HALF, MINUS_ZERO])
        self.assertEqual(get_word(final, "layers.3.mlp.gate.weight", (7, 100)), 0x3e000000)
        self.assertEqual(get_word(final, HEAD, (0, 0)), HALF)
        self.assertEqual(get_word(final, HEAD, (0, 512)), UNIT)
        self.assertEqual(charge["positions"], self.metadata()["neutral"]["positions"])
        observations = useful_changes(parent, final, ((1, edit, access),))
        self.assertEqual((observations.words, observations.positions, observations.registrations), (3, 3, 1))

        # The old interval [63,66) splits on the packed head boundary, leaving row 64 fresh.
        bad = Edit.decode(self.wire("moved-overlap.payload"))
        with self.assertRaisesRegex(ValueError, "stale dependency"):
            bad.apply(parent, 100, self.wire("moved-overlap.declaration"), anchor=base.profile, intervening=history)
        with self.assertRaisesRegex(ValueError, "router row"):
            footprint(self.wire("stale-slot.declaration"), base.profile, 100)
        stale = Edit.decode(self.wire("stale-ordinal.payload"))
        self.assertNotEqual(final.profile.layout[stale.operations[1].dst.tensor].name, NORM)
        with self.assertRaises(ValueError):
            stale.apply(parent, 100, self.wire("stale-ordinal.declaration"), anchor=base.profile, intervening=history)
        with self.assertRaisesRegex(ValueError, "stale dependency"):
            edit.apply(parent, 100, edit.declaration(100), anchor=base.profile, prior=history)
        strict, _, strict_access, _ = self.opening("strict", base)
        self.assertNotEqual(strict.id, final.id)
        with self.assertRaisesRegex(ValueError, "stale dependency"):
            self.opening("strict", parent, anchor=base.profile, intervening=history)

        for changes in (edit.changes + (Change(ENABLE, 3, 255),), edit.changes + (Change(CLEAR, 16),),
                        (Change(RELEASE, 3, 256),)):
            forbidden = replace(edit, changes=changes)
            with self.assertRaisesRegex(ValueError, "rebase"):
                forbidden.payload()
        copy = replace(edit, operations=(Op(2, edit.operations[0].dst, src=edit.operations[2].dst),))
        with self.assertRaisesRegex(ValueError, "rebase"):
            copy.payload()
        flagged_profile = Change(ALLOCATE, 3, 255).transform(base.profile)
        flag = Edit(0, (), RECIPE, changes=(Change(ENABLE, 3, 255),))
        flag_lock, _ = footprint(flag.declaration(100), flagged_profile, 100)
        with self.assertRaisesRegex(ValueError, "stale layout"):
            edit.apply(parent, 100, edit.declaration(100), anchor=base.profile, intervening=(flag_lock,))

        restored = parent
        touches = []
        for value in (UNIT, 0):
            touch = Edit(2, (Op(0, cell(base.profile, HEAD, 1, 0), (value,)),), RECIPE)
            declared = touch.declaration(100)
            touches.append(footprint(declared, base.profile, 100)[0])
            restored, _ = touch.apply(restored, 100, declared)
        self.assertEqual(restored.id, parent.id)
        with self.assertRaisesRegex(ValueError, "stale dependency"):
            edit.apply(restored, 100, edit.declaration(100), anchor=base.profile, intervening=history + tuple(touches))

        for child, access in ((final, access), (strict, strict_access)):
            old_anchor = Edit.decode(self.wire("height117.payload"))
            for height in range(101, 118):
                with self.assertRaisesRegex(ValueError, "stale layout"):
                    old_anchor.apply(child, height, old_anchor.declaration(height), anchor=base.profile,
                                     intervening=(access,))
            fresh = Edit(2, (Op(0, cell(child.profile, NORM, 1), (UNIT,)),), RECIPE)
            self.assertNotEqual(fresh.apply(child, 118, fresh.declaration(118))[0].id, child.id)

        a, b = self.wire("parent.release"), self.wire("neutral.release")
        transfers = {h: V1 + blob(raw) for h, raw in parent.chunks.items()}
        rolled = final.install(self.wire("neutral.reverse"), b, a, transfers)
        self.assertEqual(rolled.id, parent.id)
        net = u32(4) + u32(0)
        root_release, first_release = self.wire("anchor.release"), m101.release(net, u32(101)*8, 101)
        for target, source_release, target_release in ((m101, a, first_release), (base, first_release, root_release)):
            reverse, missing = target.patch(rolled, source_release, target_release)
            rolled = rolled.install(reverse, source_release, target_release, {h: V1 + blob(target.chunks[h]) for h in missing})
        self.assertEqual(rolled.manifest, base.manifest)

        dormant, write, dormant_lock, _ = self.opening("dormant", final)
        active, flip, active_lock, _ = self.opening("activate", dormant)
        self.assertEqual([active_nonzero(m) for m in (final, dormant, active)], [8, 8, 10])
        self.assertEqual(useful_changes(final, dormant, ((1, write, dormant_lock),)).words, 0)
        self.assertEqual(useful_changes(dormant, active, ((1, flip, active_lock),)).positions, 0)

    def test_whole_block_delivery_discards_erased_word_and_zero_scale_padding(self):
        base = Model(Model.inventory(self.wire("anchor.manifest"))[0])
        middle, low, low_lock, _ = self.opening("first-scale", base)
        final, high, high_lock, gross = self.opening("second-scale", middle, prior=(low_lock,))
        same, padded, padded_lock, padded_gross = self.opening("padded", middle, prior=(low_lock,))
        self.assertEqual(final.id, same.id)
        self.assertEqual((padded_gross["cells"] - gross["cells"], padded_gross["products"],
                          padded_gross["values"] - gross["values"]), (64, 64, 66))
        first = (1, low, low_lock)
        self.assertEqual(useful_changes(base, middle, (first,)).words, 1)
        actual = useful_changes(base, final, (first, (1, high, high_lock)))
        self.assertEqual(actual, useful_changes(base, same, (first, (1, padded, padded_lock))))
        self.assertEqual((actual.data_bytes, actual.addresses, actual.registrations, actual.productive_destinations),
                         (4, frozenset({(HEAD, 0)}), 1, 1))
        self.assertEqual(useful_changes(base, final, (first, (0, high, high_lock))).words, 0)

    def test_delivery_discounts_inactive_and_unchanged_destinations_and_fragmentation(self):
        p = PRODUCTION
        p = Change(ALLOCATE, 3, 255).transform(p)
        p = Change(ADD_LAYER).transform(p)
        base = words_model(p, [(HEAD, (2, 0), UNIT), (HEAD, (3, 0), UNIT)])
        ops = (
            Op(0, cell(p, HEAD, 2, 0), (UNIT,)),
            Op(2, cell(p, HEAD, 3, 0), src=cell(p, HEAD, 2, 0)),
            Op(0, cell(p, NORM, 3), (MINUS_ZERO,)),
            Op(0, cell(p, NORM, 4), (1,)),
            Op(0, cell(p, NORM, 5), (0x33000000,)),  # Decoded integer zero.
            Op(0, cell(p, NORM, 6), (0x33800000,)),  # Decoded integer one, rounded direct zero.
            Op(0, cell(p, "mtp.hnorm.weight", 0), (UNIT,)),
            Op(0, cell(p, "layers.16.input_layernorm.weight", 0), (UNIT,)),
            Op(0, cell(p, "layers.3.mlp.gate.e_score_correction_bias", 32, slot=255), (UNIT,)),
            Op(0, cell(p, "layers.3.mlp.experts.255.up_proj.weight", 0, 0, slot=255), (UNIT,)),
        )
        noop = Edit(2, ops, RECIPE)
        final, _ = noop.apply(base, 100, noop.declaration(100))
        no_access, _ = footprint(noop.declaration(100), p, 100)
        self.assertEqual(useful_changes(base, final, ((1, noop, no_access),)).data_bytes, 0)
        writers = [Edit(2, (Op(0, cell(p, HEAD, 0, i), (UNIT,)),), RECIPE) for i in (0, 1)]
        accesses = [footprint(writer.declaration(100), p, 100)[0] for writer in writers]
        middle = writers[0].apply(base, 100, writers[0].declaration(100))[0]
        split = writers[1].apply(middle, 100, writers[1].declaration(100), prior=accesses[:1])[0]
        pooled = Edit(2, tuple(edit.operations[0] for edit in writers), RECIPE)
        pool_access, _ = footprint(pooled.declaration(100), p, 100)
        single = pooled.apply(base, 100, pooled.declaration(100))[0]
        self.assertEqual(single.id, split.id)
        a = useful_changes(base, split, [(1, edit, access) for edit, access in zip(writers, accesses, strict=True)])
        b = useful_changes(base, single, ((1, pooled, pool_access),))
        self.assertEqual((a.data_bytes, a.addresses, a.registrations, a.productive_destinations), (8, {(HEAD, 0)}, 2, 1))
        self.assertEqual(a, replace(b, registrations=2))


class RustD21bEdits(TestCase):
    """Independently construct the vectors used by the Rust model tests."""

    @staticmethod
    def recipe(method="test-vector", builder="test-only"):
        return (V1 + string(method) + seq([]) + seq([]) + string("none")
                + blob(b"") + Z + u8(0) + string(builder))

    def apply_edit(self, edit, parent, height=100, **context):
        capacity = context.get("capacity")
        declared = edit.declaration(height, capacity=capacity)
        profile = context.get("anchor", parent.profile)
        locks, _ = footprint(declared, profile, height, capacity=capacity)
        result, usage = edit.apply(parent, height, declared, **context)
        return result, locks, usage

    def assert_payload(self, edit, expected, **kwargs):
        self.assertEqual(edit.payload_id(**kwargs).hex(), expected)

    def assert_delivery(self, parent, final, openings, byte_count, addresses, regs, destinations):
        data = useful_changes(parent, final, openings)
        self.assertEqual((data.words, data.data_bytes, data.positions, data.addresses,
                          data.registrations, data.productive_destinations),
                         (byte_count // 4, byte_count, len(addresses), set(addresses), regs, destinations))

    def test_rust_neutral_append(self):
        profile = Change(ALLOCATE, None, 32).transform(PRODUCTION)
        base = Model(profile)
        hc, q = "layers.0.hc_attn_fn", "layers.0.self_attn.q_proj.weight"
        first = Edit(3, (
            Op(0, Region(profile.ordinals[hc], ((0, 1), (511, 513))), (MINUS_ZERO, UNIT)),
            Op(0, Region(profile.ordinals[q], ((63, 65), (0, 1))), (0x40000000, 0x40800000)),
        ), self.recipe())
        late = Edit(2, (Op(0, cell(profile, NORM, 0), (0x40000000,)),), self.recipe())
        m101, first_access, _ = self.apply_edit(first, base)
        parent, late_access, _ = self.apply_edit(late, m101)
        history = (first_access, late_access)
        changes = (Change(GROW, None, 768, 0), Change(GROW, 0, 768, 1),
                   Change(GROW, 0, 128, 3), Change(ADD_LAYER))
        grown = profile
        for change in changes:
            grown = change.transform(grown)

        def rank_one(region):
            return Op(1, region, (UNIT,), rank=1, right=(UNIT,), scale=UNIT)

        edit = Edit(0, (rank_one(cell(grown, hc, 0, 512)), rank_one(cell(grown, q, 64, 0)),
                        Op(0, cell(grown, NORM, 512), (UNIT,))), self.recipe(), changes=changes, rebase=True)
        data = edit.payload()
        self.assertEqual(len(data), 216)
        self.assert_payload(edit, "feeda37e8621ca3b5049b9ffe85b34667c2bd32defe296ca607089c0bafb9d7d")
        self.assertEqual(H("edit-declaration", edit.declaration(100)).hex(),
                         "d36bd87e3328b526c338bf88c7b9f356e7e4f601680a5e428696a79c22bf50d0")
        final, landed_access, _ = self.apply_edit(edit, parent, anchor=profile, intervening=history)
        self.assertEqual(final.id.hex(), "614ecc9f9848791e600efa661a8474fe277b89804188ae59ccacf985d219c679")
        self.assertEqual([get_word(final, hc, (0, i)) for i in (511, 512, 768)], [MINUS_ZERO, UNIT, UNIT])
        self.assertEqual([get_word(final, q, (i, 0)) for i in (63, 64, 128)], [0x40000000, UNIT, 0x40800000])
        self.assertEqual([get_word(final, NORM, (i,)) for i in (0, 512)], [0x40000000, UNIT])
        for child, source, h_child, h_source, digest in (
            (final, parent, 118, 117, "8508ba2d0bff69e51370bb30b69ee66d8226cbeefdede2c7e88c51ac49324b71"),
            (parent, base, 117, 100, "d6d87ea234d83d4107c5eb32ea6b0ebe2fae9b67787824be353dd3ef165ea4cf"),
        ):
            net = u32(42) + u32(1)
            child_end = child.release(net, bytes([h_child])*32, h_child)
            source_end = source.release(net, bytes([h_source])*32, h_source)
            patch, missing = source.patch(child, child_end, source_end)
            self.assertEqual(H("patch", patch).hex(), digest)
            transfers = {d: V1 + blob(source.chunks[d]) for d in missing}
            self.assertEqual(child.install(patch, child_end, source_end, transfers).id, source.id)
        self.apply_edit(replace(edit, rebase=False), base)
        with self.assertRaisesRegex(ValueError, "stale dependency"):
            self.apply_edit(replace(edit, rebase=False), parent, anchor=profile, intervening=history)
        overlaps = (
            (rank_one(cell(grown, hc, 0, 768)), *edit.operations[1:]),
            (edit.operations[0], rank_one(cell(grown, q, 128, 0)), edit.operations[2]),
        )
        for ops in overlaps:
            overlap = replace(edit, operations=ops)
            for model in (parent, base):
                with self.assertRaisesRegex(ValueError, "stale dependency"):
                    self.apply_edit(overlap, model, anchor=profile, intervening=history)
        stale = replace(edit, operations=(*edit.operations[:2], Op(0, cell(profile, NORM, 512), (UNIT,))))
        with self.assertRaisesRegex(ValueError, "payload ID"):
            Edit.decode(stale.payload(), expected_payload_id=edit.payload_id(), expected_length=len(data))
        for kwargs, error in (({"expected_payload_id": Z}, "payload ID"),
                              ({"expected_length": 217}, "payload length"), ({"edit_selector": 4}, "rebase")):
            with self.assertRaisesRegex(ValueError, error):
                Edit.decode(data, **kwargs)
        with self.assertRaisesRegex(ValueError, "stale dependency"):
            self.apply_edit(edit, parent, anchor=profile, prior=history)
        copying = replace(edit, operations=(Op(2, cell(grown, hc, 0, 512), src=cell(grown, hc, 0, 768)),
                                             *edit.operations[1:]))
        activate = Change(ENABLE, None, 32)
        with self.assertRaisesRegex(ValueError, "rebase"):
            copying.payload()
        with self.assertRaisesRegex(ValueError, "rebase"):
            replace(edit, changes=(*changes, activate)).payload()
        flag = Edit(0, (), self.recipe(), changes=(activate,))
        _, flag_access, _ = self.apply_edit(flag, parent)
        with self.assertRaisesRegex(ValueError, "stale layout"):
            self.apply_edit(edit, parent, anchor=profile, intervening=(*history, flag_access))
        with self.assertRaisesRegex(ValueError, "stale layout"):
            self.apply_edit(edit, final, anchor=profile, intervening=(*history, landed_access))
        fresh = Edit(2, (Op(0, cell(grown, NORM, 0), (UNIT,)),), self.recipe())
        self.apply_edit(fresh, final, 118)

    def test_rust_frozen_selection_and_live_charge(self):
        model = Model(TINY)
        def write(lo, hi, word):
            return Edit(2, (Op(0, Region(TINY.ordinals[NORM], ((lo, hi),)), (word,) * (hi - lo)),),
                        self.recipe())
        a, b, overlap = write(0, 2, UNIT), write(2, 4, UNIT), write(3, 4, 0x40000000)
        for edit, digest in (
            (a, "e587fa058ce4e7b707b7b77b8dc650c63a3956c6fa0d1b157acf4c1f73503473"),
            (b, "0ee2081b5d8a425f42ac91c1cd625e583e9efa54d41b9baa1335e10bdad93ea7"),
            (overlap, "5286251e52e9ee24e29f2f5fbbe89a125808764be4bdd665bfdb73eb69b55158"),
        ):
            self.assert_payload(edit, digest)
        a_entry, b_entry, overlap_entry = [footprint(edit.declaration(7), TINY, 7) for edit in (a, b, overlap)]
        self.assertEqual(check_selected_openings((a_entry, b_entry))["cells"], 4)
        for pair in ((overlap_entry, b_entry), (b_entry, overlap_entry)):
            with self.assertRaisesRegex(ValueError, "selected conflict"):
                check_selected_openings(pair)
        live = SimpleNamespace(cells=3)
        first, a_locks, a_charge = self.apply_edit(a, model, 7, caps=live)
        _, b_locks, b_charge = self.apply_edit(b, first, 7, caps=live, prior=(a_locks,))
        with self.assertRaisesRegex(ValueError, "selected cells"):
            check_selected_openings(((a_locks, a_charge), (b_locks, b_charge)), caps=live)
        self.assertEqual([get_word(first, NORM, (i,)) for i in range(4)], [UNIT, UNIT, 0, 0])
        only_b, _, _ = self.apply_edit(b, model, 7, caps=live)
        self.assertEqual(only_b.id.hex(), "c26c6af4880c254b34080229efded7a69efc58b1078ff08d99a747704a585432")

    def test_rust_large_preflights(self):
        p = Config(h=2048, n=48)
        p = p.reconfigure(replace(block, attention=(32, 128)) if len(block.attention) == 2 else block
                          for block in p.configs)
        matrices = iter((ordinal, shape) for ordinal, (name, shape) in enumerate(p.names())
                        if name.startswith("layers.") and name.endswith(("q_proj.weight", "k_proj.weight",
                                                                       "v_proj.weight", "o_proj.weight"))
                        and shape[0] * shape[1] == 8388608)
        entries = []
        for expected in ("8cc65b0e3667ef1bd1a3c3b6ad7bd0e5e49b1b6caa823c7110506a14d1481525",
                         "6252b819f416bb0da7b226e420a2619e69bf8c2e8de75fb60f348058a26f38f3"):
            uses = []
            for _ in range(72):
                ordinal, shape = next(matrices)
                uses.append(u8(1) + Region(ordinal, tuple((0, n) for n in shape)).encode() + u64(7))
            data = V2 + u8(0) + u64(7) + seq([]) + seq(sorted(uses))
            self.assertEqual((len(data), H("edit-declaration", data).hex()), (2533, expected))
            entry = footprint(data, p, 7)
            self.assertEqual((entry[1]["cells"], entry[1]["positions"]), (603979776, 9216))
            check_selected_openings([entry])
            entries.append(entry)
        with self.assertRaisesRegex(ValueError, "selected cells"):
            check_selected_openings(entries)
        self.assertEqual(check_selected_openings(entries, capacity=Capacity(data=1))["cells"], 1207959552)
        self.assertEqual(_limits(V2, 0)["cells"], 1073741824)

    def test_rust_final_group_and_pooling(self):
        base = Model(TINY)

        def write(col, value):
            return Op(0, cell(TINY, HEAD, 0, col), (value,))

        recipe = self.recipe("delivery", "vector")
        a, b, c = [Edit(2, (op,), recipe) for op in (write(0, 0x3b800000), write(1, UNIT), write(2, HALF))]
        pooled = Edit(3, (write(1, UNIT), write(2, HALF)), recipe)
        for edit, digest in (
            (a, "2977e09872a89f8ac48f6bfd2b4cd9c15e052a6c6a61ea896ee850997a9a20a6"),
            (b, "eee070d6345b2d20c8908dd8cbd4fc10191e8c54a66d74d6590e33835ddc684d"),
            (c, "495318131d8bed128a840b07009698fad2bae73def5ec7703fa4ce5fd76e3611"),
            (pooled, "6a15b986bbb43fa15c012ba0467c8735e1b76596b7bef475940d1e8b0253d313"),
        ):
            self.assert_payload(edit, digest)
        lengths = dict(loss_lengths=(17,), graded_lengths=())
        addr = [(HEAD, 0)]
        middle, a_locks, _ = self.apply_edit(a, base)
        final, b_locks, _ = self.apply_edit(b, middle, prior=(a_locks,))
        self.assertEqual(final.id.hex(), "7f091f0307727499be88ae2ee59fe876d54a114f8a2cc98dc0f4fbd0c704d0ba")
        self.assert_delivery(base, middle, [(1, a, a_locks)], 4, addr, 1, 1)
        self.assert_delivery(base, final, [(1, a, a_locks), (1, b, b_locks)], 4, addr, 1, 1)
        self.assertEqual([active_nonzero(m) for m in (base, middle, final)], [0, 1, 1])
        self.assertEqual(delivery_score((base, middle, final), (1, 1), **lengths), 34)
        self.assertEqual(delivery_score((base, middle, final), (0, 1), **lengths), 34)
        self.assertEqual(delivery_score((base, middle, final), (0, 0), **lengths), 0)

        together, both_locks, _ = self.apply_edit(pooled, base)
        middle, b_locks, _ = self.apply_edit(b, base)
        separate, c_locks, _ = self.apply_edit(c, middle, prior=(b_locks,))
        self.assertEqual(separate.id, together.id)
        self.assertEqual(together.id.hex(), "a71f3d9395d98ff24218bf1b6fe1281143f1a3fe6133fa05806c5fc58d7ef470")
        self.assert_delivery(base, together, [(1, pooled, both_locks)], 8, addr, 1, 1)
        self.assert_delivery(base, separate, [(1, b, b_locks), (1, c, c_locks)], 8, addr, 2, 1)
        self.assertEqual(delivery_score((base, together), (1,), **lengths), 34)
        self.assertEqual(delivery_score((base, middle, separate), (1, 1), **lengths), 51)

    def test_rust_padded_repair(self):
        base = words_model(TINY, [(HEAD, (0, 0), 0x3b800000)])
        def norm(i):
            return cell(TINY, NORM, i)

        recipe = self.recipe("delivery", "vector")
        repair = Op(0, cell(TINY, HEAD, 0, 1), (UNIT,))
        plain = Edit(2, (repair,), recipe)
        padded = Edit(3, (
            repair, Op(1, cell(TINY, HEAD, 1, 0), (UNIT,), rank=1, right=(UNIT,)),
            Op(0, norm(1), (0,)), Op(0, norm(2), (MINUS_ZERO,)),
            Op(0, norm(3), (1,)), Op(0, norm(4), (0x37000000,)), Op(2, norm(6), src=norm(5)),
        ), recipe)
        self.assert_payload(padded, "6c40de50fe5fe2b9dd6e80cc01c8af351c4dccd29e9ba72d65e3863b32880927")
        raw, locks, usage = self.apply_edit(padded, base)
        clean, clean_locks, clean_usage = self.apply_edit(plain, base)
        self.assertEqual(raw.id.hex(), "3caad1ebe70dc6f74a41d817564ffa0b67758cc8cb270c34a782ae64446898a6")
        self.assertGreater(usage["positions"], clean_usage["positions"])
        self.assertEqual(usage["products"], 1)
        for model, edit, access in ((raw, padded, locks), (clean, plain, clean_locks)):
            self.assert_delivery(base, model, [(1, edit, access)], 4, [(HEAD, 0)], 1, 1)
            self.assertEqual(active_nonzero(model), 1)

    def test_rust_router_move_and_tiled_traversal(self):
        p = Change(ADD_LAYER).transform(TINY)
        blocks = list(p.configs)
        blocks[1] = replace(blocks[1], slots=tuple((slot * 2, on) for slot, on in blocks[1].slots))
        p = p.reconfigure(blocks)
        router = "layers.1.mlp.gate.weight"
        base = words_model(p, [(router, (1, 0), UNIT)])
        allocate = Change(ALLOCATE, 1, 1)
        grown = allocate.transform(p)
        recipe = self.recipe("delivery", "vector")
        edit = Edit(0, (
            Op(0, Region(grown.ordinals[router], ((2, 3), (0, 2)), 2), (UNIT, UNIT)),
            Op(0, cell(grown, router, 1, 0, slot=1), (0x41800000,)),
            Op(0, cell(grown, "layers.4.input_layernorm.weight", 0), (UNIT,)),
            Op(0, cell(grown, "mtp.enorm.weight", 0), (UNIT,)),
        ), recipe, changes=(allocate,))
        self.assert_payload(edit, "b1dae67c2b4762266ca56c6ef4c3e0b8780755727d9ee5ebffc7f0edde3270fb")
        final, locks, _ = self.apply_edit(edit, base)
        self.assertEqual(final.id.hex(), "70b8272e1354430cb03f7b4ebdf09602d1d3e3df87f5d25d75484d4dd2402aec")
        self.assert_delivery(base, final, [(1, edit, locks)], 4, [(router, 0)], 1, 1)
        self.assertEqual(active_nonzero(final), 2)

        base = Model(PRODUCTION)
        edit = Edit(3, (
            Op(0, Region(PRODUCTION.ordinals[EMBED], ((255, 257), (255, 257))), (0, UNIT, UNIT, 0)),
            Op(0, cell(PRODUCTION, EMBED, 254, 256), (UNIT,)),
        ), recipe)
        self.assert_payload(edit, "c324fad6071e4d16b74a8f3ec49f2e153b7bebd28013d5d43bd4f448cc8a5c3a")
        final, locks, _ = self.apply_edit(edit, base)
        self.assertEqual(final.id.hex(), "8db13a742300da0b8f62eabe37f79604c676c3448e49ddd7c2d4229cdebeab11")
        self.assert_delivery(base, final, [(1, edit, locks)], 12, [(EMBED, 1), (EMBED, 605)], 1, 1)

    def test_rust_size_gain_and_evidence(self):
        base = Model(TINY)
        changes = (Change(RELEASE, 1, 10), Change(RELEASE, 1, 11))
        p = TINY
        for change in changes:
            p = change.transform(p)
        edit = Edit(4, (Op(0, cell(p, NORM, 0), (UNIT,)),), self.recipe("delivery", "vector"),
                    changes=changes)
        self.assert_payload(edit, "b7eb95dad115ec2dee4bcedbda1e05fc9a693f4a90da5484ddb17b17e846ec5f")
        final, locks, _ = self.apply_edit(edit, base)
        self.assertEqual(final.id.hex(), "59f71029477a451490721650566d8e224e96c7d53186e0842824b9d90c6033c5")
        self.assertEqual(prune_gain(base.size, final.size, base.size, 0)[0:2], (1, 1))
        self.assert_delivery(base, final, [(0, edit, locks)], 0, [], 0, 0)
        self.assert_delivery(base, final, [], 0, [], 0, 0)
        self.assert_delivery(base, final, [(1, edit, locks)], 4, [(NORM, 0)], 1, 1)

    def test_rust_launch_padding_and_independent_limits(self):
        dst = Region(PRODUCTION.ordinals[HEAD], ((0, 98304), (0, 512)))
        edit = Edit(1, (Op(1, dst, (0,) * (98304 * 64), rank=64, right=(0,) * (512 * 64)),),
                    self.recipe("delivery", "vector"))
        payload = edit.payload()
        self.assertEqual((len(payload), H("edit-payload", payload).hex()),
                         (25297002, "fa11989fa957d8456494125bf4b231877c29c32d2b1092dd1f651adfb2f87ab1"))
        decoded = Edit.decode(payload)
        usage = decoded._validate_operations(_limits(V2, 0), None)
        locks, charge = footprint(edit.declaration(100), PRODUCTION, 100)
        self.assertEqual((4*usage["values"], charge["cells"], usage["products"]),
                         (25296900, 50331648, 3221225472))
        self.assertEqual((len(locks), charge["positions"], charge["raw_bytes"]), (1, 768, 402653184))
        # S omits the one active embedding lookup from the launch dense count.
        launch = PRODUCTION.active - PRODUCTION.h
        self.assertEqual((launch, 404352 * (launch + launch)), (197897824, 160040761860096))

    def test_rust_independent_limits_and_saturation(self):
        capacity = Capacity(data=2, positions=1, registration=3)
        self.assertEqual(_limits(V2, 0, capacity),
                         dict(payload=2**34, products=2**34, values=2**32, cells=2**32, rank=256,
                              structural=2**33, positions=2**16, raw=2**35, uses=2**20, operations=2**19,
                              declaration=2**26, work=720000000000000))
        owner = document(6).decode().split("### 06 parameters\n", 1)[1]
        frozen = {name: int(value) for name, value, *_ in rows(owner)}
        self.assertEqual(frozen["Winners"] << capacity.registration, 64)
        self.assertNotIn("DeclaredUses", frozen)
        saturated = _limits(V2, 0, Capacity(data=96, positions=MAX_U64))
        self.assertEqual((saturated["payload"], saturated["values"], saturated["raw"]),
                         (2**128 - 1, 2**126, 2**128 - 1))
