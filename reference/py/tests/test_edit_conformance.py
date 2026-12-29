from dataclasses import replace
from pathlib import Path
from unittest import TestCase

from reference.py.nacre_ref.admission import Declaration, preflight_declaration
from reference.py.nacre_ref.capacity import Capacity, edit_limits
from reference.py.nacre_ref.edits import read_declaration
from reference.py.nacre_ref.model import Model, NORM, PRODUCTION, TINY
from reference.py.nacre_ref.nbe import Reader, V2, u32, u64
from reference.py.nacre_ref.staging import changes


REGISTRATION_VECTOR = Path(__file__).with_name("fixtures") / "edit-registration.nbe"


def signed_registration_vector():
    from reference.py.nacre_ref.consensus import Body
    from reference.py.nacre_ref.edits import fixture
    from reference.py.nacre_ref.nbe import blob
    from reference.py.nacre_ref.replay import replay
    from reference.py.tests.checkpoints import fake_work, network
    from reference.py.tests.test_mined_replay import authority, commitment, restamp

    net = network()
    parent = net.parent
    author, producer = net.keys["author-a"], net.keys["producer"]
    valid = commitment(parent, author, replace(fixture(0), version=V2))
    declared = valid.declared
    _, region, height = declared.uses[0]
    raw = V2 + bytes([0]) + u64(height) + bytes([0, 1, 2]) + region.encode() + u64(height)
    bad = restamp(replace(valid, declared=replace(declared, raw=raw, uses=((2, region, height),)),
                          hidden=bytes(32)))
    bad = replace(bad, auth=authority(author, parent.net, "commit-sign", bad.core, initial=True))
    assert bad.encode() < valid.encode()
    wire = Body((bad.encode(), valid.encode())).encode()
    with fake_work():
        child = replay(net, parent, wire, producer=producer).child
    assert tuple(entry.commit.id for entry in child.registrations) == (valid.id,)
    return blob(child.header.encode()) + blob(wire)


class EditConformance(TestCase):
    def test_signed_block_skips_raw_use_mode_and_enrolls_next_candidate(self):
        self.assertEqual(signed_registration_vector(), REGISTRATION_VECTOR.read_bytes())

    def test_registration_frames_raw_mode_and_checks_it_at_preflight(self):
        height = 100
        use = bytes([2]) + u64(PRODUCTION.ordinals[NORM]) + bytes([0, 1]) + u32(0) + u32(1) + u64(height)
        wire = V2 + bytes([0]) + u64(height) + bytes([0, 1]) + use
        limits = edit_limits(Capacity())
        reader = Reader(wire + b"following")
        declared = Declaration.read(reader, limits)
        self.assertEqual(declared.raw, wire)
        self.assertEqual(reader.take(9), b"following")
        self.assertEqual(read_declaration(Reader(wire)), wire)
        with self.assertRaisesRegex(ValueError, "use mode"):
            preflight_declaration(declared, PRODUCTION, height, limits, lambda _: None)

    def test_packed_kv_remap_charges_equal_zero_fields(self):
        a = Model(PRODUCTION.grow(5, 3, 192))
        b = Model(PRODUCTION.grow(6, 3, 192))
        name = "layers.3.self_attn.kv_b_proj.weight"
        self.assertEqual(a.profile.layout[a.profile.ordinals[name]].shape, (1280, 128))
        self.assertEqual(b.profile.layout[b.profile.ordinals[name]].shape, (1280, 128))
        self.assertEqual(changes(a, b), (13, 5_242_880))
        self.assertEqual(a.chunks, b.chunks)

    def test_tiny_restore_rejects_initial_bypass(self):
        manifest = bytearray(Model(TINY).manifest)
        manifest[5] = 1
        configs = (replace(TINY.configs[0], bypass=True), *TINY.configs[1:])
        with self.assertRaisesRegex(ValueError, "bypass"):
            Model.restore(TINY.reconfigure(configs), bytes(manifest), {})
        for profile in (TINY, replace(TINY, legacy_manifest=True, manifest_selector=3)):
            with self.assertRaisesRegex(ValueError, "bypass"):
                Model(profile.reconfigure(configs))

    def test_tiny_version_freezes_fields_and_chunks(self):
        key = (TINY.ordinals[NORM], 0)
        raw = bytearray(u32(0x3f800000) + bytes(60))
        model = Model(TINY, {key: raw})
        published_id = model.id
        raw[:4] = u32(0x40000000)
        self.assertEqual(model.fields[key][:4], u32(0x3f800000))
        self.assertEqual(model.id, Model(TINY, dict(model.fields)).id)
        self.assertEqual(model.id, published_id)
        with self.assertRaises(TypeError):
            model.fields[key] = bytes(raw)
        digest = next(iter(model.chunks))
        with self.assertRaises(TypeError):
            model.chunks[digest] = bytes(raw)

    def test_recipe_limits_survive_decode_and_apply(self):
        from reference.py.nacre_ref.edits import Edit, Op
        from reference.py.nacre_ref.model import Region
        from reference.py.nacre_ref.nbe import H, V1, string

        dst = Region(TINY.ordinals[NORM], ((0, 1),))
        operation = Op(0, dst, (0x3f800000,))
        recipe = V1 + string("a" * 257) + b"\0\0" + string("none") + b"\0" + bytes(33) + string("x")
        payload = V2 + bytes([2, 0, 1]) + operation.encode(V2) + recipe
        edit = Edit.decode(payload, expected_version=V2, text_bytes=512)
        self.assertEqual(edit.payload(), payload)
        self.assertEqual(edit.payload_id(), H("edit-payload", payload))
        declaration = edit.declaration(100)
        changed, _ = edit.apply(Model(TINY), 100, declaration)
        self.assertEqual(changed.fields[TINY.ordinals[NORM], 0][:4], u32(0x3f800000))

    def test_low_rank_rounds_halfway_to_even_under_upward_mode(self):
        import ctypes
        import platform

        from reference.py.nacre_ref.edits import Op, _low_rank
        from reference.py.nacre_ref.model import Region

        system = ctypes.CDLL(None)
        if not hasattr(system, "fesetround") or platform.system() not in ("Darwin", "Linux"):
            self.skipTest("C floating-point environment is unavailable")
        machine = platform.machine()
        upward = {"arm64": 0x400000, "aarch64": 0x400000, "x86_64": 0x800}.get(machine)
        if upward is None:
            self.skipTest("FE_UPWARD value is unavailable")
        previous = system.fegetround()
        try:
            self.assertEqual(system.fesetround(upward), 0)
            one = 0x3f800000
            op = Op(1, Region(0, ((0, 1), (0, 1))), (one, 0x25000000, 0xbf800000),
                    rank=3, right=(one,) * 3, scale=one)
            self.assertEqual(list(_low_rank(op, iter((0,)))), [0])
            self.assertEqual(system.fegetround(), upward)
        finally:
            system.fesetround(previous)

    def test_second_low_rank_stops_at_rank_before_factor_parts(self):
        from reference.py.nacre_ref.admission import Usage
        from reference.py.nacre_ref.edits import Edit
        from reference.py.nacre_ref.model import Region

        dst = Region(0, ((65536, 131073), (0, 512)))
        head = V2 + bytes([1, 0, 1, 1]) + dst.encode() + u32(64)
        remaining = Usage(products=65536 * 512 * 64).remaining(edit_limits(Capacity()))

        def parts():
            yield head
            self.fail("read factors after the aggregate product allowance was exceeded")

        with self.assertRaisesRegex(ValueError, "products"):
            Edit.decode_parts(parts(), len(head) + 32 * 1024**2, remaining=remaining)

    def test_manifest_rejects_impossible_config_before_reading_blocks(self):
        from reference.py.nacre_ref.model import _PartsReader

        header = V2 + bytes(2) + u32(512) + bytes([16])

        def parts():
            yield header
            self.fail("read BlockCfg after the minimum manifest size was exceeded")

        reader = _PartsReader(parts(), 512)
        with self.assertRaisesRegex(ValueError, "manifest minimum length"):
            Model.read_profile(reader)

    def test_manifest_checks_dense_slot_count_before_slot(self):
        index = bytearray(Model(TINY).manifest)
        self.assertEqual(index[10], 0)
        index[10:11] = bytes([1]) + u32(0) + bytes([2])
        reader = Reader(index)
        with self.assertRaisesRegex(ValueError, "layer slot count"):
            Model.read_profile(reader)
        self.assertEqual(reader.pos, 11)

    def test_rebind_rejects_routed_matrix_row_shift(self):
        from reference.py.nacre_ref.edits import RELEASE, Change, Locks
        from reference.py.nacre_ref.model import Region

        profile = PRODUCTION
        name = "layers.3.mlp.experts.1.up_proj.weight"
        region = Region(profile.ordinals[name], ((0, 1), (0, 1)), 1)
        locks = Locks(profile, (), ((1, region),), False, V2)
        live = Change(RELEASE, 3, 0).transform(profile)
        with self.assertRaisesRegex(ValueError, "stale slot row"):
            locks.bind(region, live)

    def test_recipe_probe_limit_is_used_by_the_codec(self):
        from reference.py.nacre_ref.edits import Edit, Op, RecipeLimits
        from reference.py.nacre_ref.model import Region
        from reference.py.nacre_ref.nbe import V1, seq, string

        op = Op(0, Region(TINY.ordinals[NORM], ((0, 1),)), (0x3f800000,))
        probe = string("x") + b"\0" + bytes(32)
        recipe = V1 + string("test") + seq([probe, probe]) + b"\0" + string("none") + bytes(34) + string("x")
        payload = Edit(2, (op,), recipe).payload()
        with self.assertRaisesRegex(ValueError, "length"):
            Edit.decode(payload, recipe_limits=RecipeLimits(probes=1))

    def test_low_rank_shared_fraction_oracle(self):
        from struct import unpack_from

        from reference.py.nacre_ref.edits import Op, _low_rank
        from reference.py.nacre_ref.model import Region
        from reference.py.nacre_ref.scorer import weight

        root = Path(__file__).resolve().parents[3]
        raw = (root / "crates/nacre-edit/tests/fixtures/low_rank.bin").read_bytes()
        reader = Reader(raw)
        destination = Region(0, ((0, 1), (0, 1)))
        for index in range(reader.uint(2)):
            base, scale, rank = unpack_from("<IIH", reader.take(10))
            left = unpack_from(f"<{rank}I", reader.take(4 * rank))
            right = unpack_from(f"<{rank}I", reader.take(4 * rank))
            expected = reader.option(lambda: reader.uint(4))
            reader.option(lambda: reader.uint(4))
            op = Op(1, destination, left, rank=rank, right=right, scale=scale)
            with self.subTest(case=index):
                if expected is None:
                    with self.assertRaises(ValueError):
                        weight(next(_low_rank(op, iter((base,)))))
                else:
                    self.assertEqual(next(_low_rank(op, iter((base,)))), expected)
        reader.finish()

    def test_strict_write_conflicts_with_prior_copy_source(self):
        from reference.py.nacre_ref.admission import check_intervening
        from reference.py.nacre_ref.edits import Locks
        from reference.py.nacre_ref.model import Region

        src = Region(PRODUCTION.ordinals[NORM], ((0, 1),))
        dst = replace(src, axes=((1, 2),))
        earlier_copy = Locks(PRODUCTION, (), ((0, src), (1, dst)), False, V2)
        strict_write = Locks(PRODUCTION, (), ((1, src),), False, V2)
        rebase_write = replace(strict_write, rebase=True)
        with self.assertRaisesRegex(ValueError, "stale dependency"):
            check_intervening(strict_write, (earlier_copy,))
        check_intervening(rebase_write, (earlier_copy,))

    def test_useful_delivery_uses_first_logical_word_and_caps_copy_data(self):
        from reference.py.nacre_ref.capacity import ComparisonDelivery, useful_delivery
        from reference.py.nacre_ref.edits import Edit, Op, fixture
        from reference.py.nacre_ref.model import EMBED, HEAD, Region
        from reference.py.tests.test_edits import words_model

        one = 0x3f800000
        parent = words_model(PRODUCTION, ((EMBED, (0, 0), one), (HEAD, (0, 0), one), (NORM, (0,), one)))
        head = PRODUCTION.ordinals[HEAD]
        recipe = fixture(0).recipe
        ops = (Op(0, Region(head, ((2, 4), (255, 257))), (0, one, one, 0)),
               Op(0, Region(head, ((4, 5), (0, 1))), (one,)))
        edit = Edit(2, ops, recipe)
        final, _ = edit.apply(parent, 100, edit.declaration(100))
        delivery = useful_delivery(parent, (parent, final), (ComparisonDelivery(1, bytes(32), ops),), 1)
        self.assertEqual((delivery.data, delivery.positions, delivery.registrations, delivery.destinations),
                         (12, 2, 1, 2))
        norm = PRODUCTION.ordinals[NORM]
        copy = Op(2, Region(norm, ((1, 2),)), src=Region(norm, ((0, 1),)))
        edit = Edit(2, (copy,), recipe)
        final, _ = edit.apply(parent, 100, edit.declaration(100))
        delivery = useful_delivery(parent, (parent, final), (ComparisonDelivery(1, bytes(32), (copy,)),), 1)
        self.assertEqual((delivery.data, delivery.productive_bytes, delivery.positions), (0, 4, 1))

    def test_registration_defers_derived_declaration_predicates(self):
        from reference.py.nacre_ref.edits import ALLOCATE, ENABLE, GROW, RELEASE, Change
        from reference.py.nacre_ref.model import Region
        from reference.py.nacre_ref.nbe import seq, u8

        height = 100
        limits = replace(edit_limits(Capacity()), operations=2)
        norm = PRODUCTION.ordinals[NORM]
        dst = Region(norm, ((0, 1),))
        writes = tuple((1, Region(norm, ((i, i + 1),))) for i in range(3))
        cases = (
            (True, (), ((0, dst), (1, writes[1][1])), "rebase source"),
            (True, (Change(RELEASE, 3, 31),), (), "rebase structure"),
            (True, (), (), "missing rebase destination"),
            (False, (Change(RELEASE, 3, 31), Change(ALLOCATE, 3, 32)), ((1, dst),), "release sequence"),
            (False, (Change(ENABLE, 3, 31), Change(ALLOCATE, 3, 32)), ((1, dst),), "structural sequence"),
            (False, (), writes, "declared operations"),
            (False, (Change(GROW, 0, 768, 0),), ((1, dst),), "global growth"),
            (False, (Change(GROW, -1, 768, 2),), ((1, dst),), "grow attention kind"),
            (False, (Change(GROW, None, 768, 11),), ((1, dst),), "grow axis"),
        )
        for rebase, changes, uses, reason in cases:
            with self.subTest(reason=reason):
                raw = V2 + u8(rebase) + u64(height) + seq(u8(c.tag) + c.args() for c in changes)
                raw += seq(sorted(u8(mode) + region.encode() + u64(height) for mode, region in uses))
                declaration = Declaration.read(Reader(raw), limits)
                with self.assertRaisesRegex(ValueError, reason):
                    preflight_declaration(declaration, PRODUCTION, height, limits, lambda _: None)
        for lo, hi in ((1, 1), (2, 1)):
            # An invalid endpoint relation is representable on the wire.
            raw = V2 + bytes([0]) + u64(height) + bytes([0, 1, 1]) + u64(norm)
            raw += bytes([0, 1]) + u32(lo) + u32(hi) + u64(height)
            declaration = Declaration.read(Reader(raw), limits)
            with self.assertRaises(ValueError):
                preflight_declaration(declaration, PRODUCTION, height, limits, lambda _: None)

    def test_selected_declarations_reserve_operations_before_decoding(self):
        from reference.py.nacre_ref.admission import priority, select
        from reference.py.nacre_ref.ledger import Account
        from reference.py.nacre_ref.model import Region
        from reference.py.nacre_ref.nbe import root
        from reference.py.tests.test_admission import context, declaration, digest, enroll_at, record

        a, b = digest(1), digest(2)
        ctx = context(101, ((a, Account(1200)), (b, Account(1200))))
        norm = PRODUCTION.ordinals[NORM]
        spans = tuple(Region(norm, ((i, i+1),)) for i in range(3))
        records = (record(ctx, a, digest(3), declaration(100, spans[:1])),
                   record(ctx, b, digest(4), declaration(100, spans[1:])))
        enrolled = enroll_at(101, records, {101: ctx}, ctx.snapshot).registered
        seed = digest(5)
        ids = tuple(entry.commit.id for entry in sorted(enrolled, key=lambda e: priority(e, seed)))
        self.assertEqual(len(ids), 2)
        limits = replace(edit_limits(ctx.capacity), operations=2)
        with self.assertRaisesRegex(ValueError, "accepted operations"):
            select(enrolled, ids, seed, root(ids), ctx, 2, None, live=ctx.capacity, last_structure=0, limits=limits)
