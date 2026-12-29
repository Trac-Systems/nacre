from dataclasses import replace
from itertools import islice
from math import exp, log, prod
from pathlib import Path
from struct import pack, unpack
from unittest import TestCase

from reference.py.nacre_ref.edits import Edit, credit, fixture
from reference.py.nacre_ref.model import (
    EMBED, MAX_U32, NACRE, PRODUCTION, TINY, TOKENIZER, C, V, Config, Model, Region, dimensions, zero,
)
from reference.py.nacre_ref.nbe import H, Reader, V1, V2, Z, blob, seq, string, u8, u32, varint


class ModelVectors(TestCase):
    def test_tokenizer_and_workbench(self):
        assert len(TOKENIZER) == 123
        assert H("tokenizer", TOKENIZER).hex() == "f3f6ed0c91b5c129ec31d3541d758f19cd694a0e473a8eeff9c3ec1aed82c1dd"

        def fp(x):
            return unpack("<f", pack("<f", x))[0]

        e = fp(1e-6)
        assert fp(.5 + e) == 0.5000010132789612
        c = fp(.25 + e)
        for _ in range(39):
            c = fp(c / fp(fp(fp(fp(c + c) + c) + c) + e))
        assert c == 0.2499997615814209
        assert round(exp(-2.5), 6) == .082085
        assert round(log(V), 11) == 11.95040590251

    def test_profiles(self):
        for p, counts, digest, components in [
            (TINY, (5020566, 281, 355, 24202),
             "9e757cede46685c8a001911521088b92a4fddf5a99317fe211e17372ff5fa17f",
             (2478080, 3158, 1786, 1376, 2304, 768, 10188, 52250, 12156, 2521130)),
            (NACRE, (10022888478, 5399, 153498, 5182504),
             "5e5c2a21e2efb79821f5d8e29f68338aaab8993fb67d759c2ed32c0faf5e6b3b",
             (317194240, 397366, 35246240, 19679232, 37748736, 5505024, 181731360, 9178690558, 209809440, 3946822654))]:
            m = Model(p)
            assert dimensions(p) == counts
            assert len(m.manifest) == counts[-1] and m.size == counts[0]
            assert m.manifest[:5] == V1 + u8(p.tag) + u8(0) + u8(p.n)
            assert m.id.hex() == digest
            def size(prefix):
                return sum(prod(t.shape) for t in p.layout if t.name.startswith(prefix))
            common = size("layers.0.") - size("layers.0.mlp.") - size("layers.0.self_attn.")
            assert (size("embed"), common, size("layers.0.self_attn."), size("layers.3.self_attn."),
                    size("layers.0.mlp."), size("layers.3.mlp.experts.0."), size("layers.3.mlp."),
                    size("layers.") + p.h, size("mtp."), p.active) == components
        assert NACRE.active + (V - 1) * 2048 == 4264014846
        assert 11 * 1048576 * 512 * 2 == 11 * 2**30

    def test_isolated_tokenizer_frames(self):
        # 01 supplies the two single-symbol mappings. Keep them out of the pool.
        symbols = {32: "A", 33: "B"}
        cases = [([154843, 32, 154844, 154829], [154845, 33, 154846], "A"),
                 ([154843, 33, 154844, 154829], [154845, 32, 154846], "B")]
        history = []
        for request, response, name in cases:
            opening, token, close, stop = request
            assert (opening, close, stop) == (154843, 154844, 154829)
            assert (symbols[token], {}) == (name, {})
            assert response[0] == 154845 and response[-1] == 154846
            assert symbols[response[1]] != name
            history.extend(request + response)
        assert history.count(154829) == 2

    def test_growth(self):
        for e, expected in [(273, (67092685977, 36488, 1024334, 34709935)),
                            (834, (199939807956, 108857, 3051440, 103463374)),
                            (4213, (1000100993637, 544748, 15260903, 517987043))]:
            assert dimensions(replace(NACRE, e=e)) == expected
            assert 16384 * expected[0] + 4096 * expected[3] == {
                273: 1099388738940928, 834: 3276237599531008, 4213: 16387776354676736}[e]

    def test_tiles_regions(self):
        t = NACRE.layout[0]
        assert t.count == 4840
        for coord, addr in [((31, 0), (0, 7936)), ((32, 0), (0, 8192)), ((255, 255), (0, 65535)),
                           ((255, 256), (1, 65280)), ((256, 0), (8, 0)), ((154879, 2047), (4839, 65535))]:
            assert t.address(coord) == addr and t.inverse(*addr) == coord
        area = Region(0, ((254, 258), (254, 258)))
        cells = [t.inverse(j, x) for j, a, b in area.runs(NACRE) for x in range(a, b)]
        assert cells == [(r, c) for r in range(254, 258) for c in range(254, 258)]
        col = Region(0, ((0, V), (0, 1)))
        assert len({j for j, _, _ in col.runs(NACRE)}) * 2 == 1210
        assert 1210 * C * 4 == 605 * 2**19
        assert len(list(Region(0, ((0, 1), (0, 2048))).runs(NACRE))) == 8
        assert Region(0, ((0, 256), (0, 512))).ranges(NACRE) == {0: [(0, C)], 1: [(0, C)]}
        # Charged tiles equal the distinct tiles actually read, also across column tiles
        # with a nonzero first row and with more than 65,536 rows.
        for reg, tiles in [(Region(0, ((300, 600), (0, 512))), 4), (Region(0, ((0, 98304), (0, 512))), 768)]:
            charged = list(reg.chunks(NACRE))
            assert len(charged) == len(set(charged)) == tiles
            assert set(charged) == {j for j, _, _ in reg.runs(NACRE)}
        tiny = Region(0, ((4095, 4097), (0, 16)))
        assert list(tiny.runs(TINY)) == [(0, 65520, 65536), (1, 0, 16)]
        for suffix in ("mlp.gate.weight", "mlp.experts.1.gate_proj.weight"):
            i = next(i for i, t in enumerate(TINY.layout) if t.name.endswith(suffix))
            reg = Region(i, ((1, 2), (0, 1)), 1)
            assert reg.resolve(TINY) == TINY.layout[i]
            with self.assertRaises(ValueError):
                replace(reg, slot=0).resolve(TINY)

    def test_chunks_and_patch(self):
        assert zero(1).hex() == "de7bd180117e30d09dfb397be9d1db715987138562af62b86cc7ae1a5354be07"
        assert zero(16).hex() == "48a86ffb46c8a1f1ddaef6e16c85444f41a1fcfecc2085f3aa90c2a8166633d5"
        assert zero(C).hex() == "5789199d558fb37576dac60ea77235fcbadcefa21482fa5ad4b08bbbfb7ba543"
        assert len(V1 + blob(bytes(4 * C))) == 262149
        old, edit = Model(), fixture(0)
        new, charge = Edit.decode(edit.payload()).apply(old, 0, edit.declaration(0))
        assert len(new.manifest) == 24202
        assert new.id.hex() == "8fdf0cdc1fe71b4a66ce2941d45db5f23c9cfd0b776fbb6515b951fa7bee753a"
        assert charge["positions"] == 3 and charge["raw_bytes"] == 1048704
        assert sorted(new.fields) == [(0, 0), (218, 0), (219, 0)]
        net = u32(4) + u32(0)
        a, b = old.release(net, Z, 0), new.release(net, bytes([1]) * 32, 1)
        with self.assertRaises(ValueError):
            old.release(u32(0) + u32(4), Z, 0)
        with self.assertRaises(ValueError):
            new.patch(old, V1 + bytes(4) + a[6:], V1 + bytes(4) + b[6:])
        with self.assertRaises(ValueError):
            new.patch(old, a, V1 + u32(5) + b[6:])
        assert len(a) == len(b) == 82
        index, missing = new.patch(old, a, b)
        assert [x.hex() for x in missing] == [
            "c3a27df89e887998e73946aeea6d01236bab72e547e2c5bacfe2bd581988d69a",
            "fe5c39b5b49c2addf66080dcec0e59a082418945928ba9abf0cc651314332a8f"]
        assert sum(len(new.chunks[d]) for d in missing) == 262208
        assert old.patch(new, b, a)[1] == []
        fields = {d: V1 + blob(raw) for d, raw in new.chunks.items()}
        assert old.install(index, a, b, fields).id == new.id
        with self.assertRaises(ValueError):
            old.install(index + b"x", a, b, fields)
        with self.assertRaises(ValueError):
            edit.apply(old, 1, edit.declaration(0))
        with self.assertRaises(ValueError):
            edit.apply(new, 0, edit.declaration(0))
        with self.assertRaises(ValueError):
            Model(TINY, {(218, 0): u32(0x41800001) + bytes(60)})

    def test_cost_of_structure_and_credit(self):
        def chunks(n):
            return (n + C - 1) // C
        matrix = 3 * chunks(896 * 2048)
        assert matrix == 84
        assert [matrix + chunks(e * 2048) + chunks(e) + 1 for e in (33, 32)] == [88, 87]
        assert [3 * (e + 1) * chunks(912 * 2048) + 1 for e in (32, 273)] == [2872, 23839]
        assert 3 * chunks(6160 * 2048) + 1 == 580
        for l, expected in [(4, 3330), (3, 3093)]:
            assert 1 + sum(t.count for t in NACRE.layout if t.name.startswith(f"layers.{l}.")) == expected
        assert divmod(3 * 896 * 2048 + 2049, 1281) == (4299, 54)
        assert credit(785, 0) == (0, 0)
        minimum = 100 * 1281
        for size, want in [(120, 0), (100, 0), (97, 3), (120, 0), (97, 0)]:
            amount, minimum = credit(minimum, size * 1281)
            assert amount == want
        recipe = V1 + string("x") + seq([]) * 2 + string("none") + blob(b"") + Z + u8(0) + string("x")
        op = u8(0) + Region(218, ((0, 1),)).encode(V1) + seq([u32(0)])
        assert (len(recipe), len(op), len(V1 + u8(2) + seq([op]) + recipe)) == (47, 20, 71)


def uniform_production(h, n, d, f, e, linear, sparse):
    profile = Config(h=h, n=n, d=d, f=f, e=e)
    return profile.reconfigure(replace(cfg, attention=sparse if profile.is_sparse(l, n) else linear)
                               for l, cfg in enumerate(profile.configs))


class ProductionModelVectors(TestCase):
    def test_d21b_definition_selectors_bind_cache_without_changing_model_bytes(self):
        from reference.py.nacre_ref.scorer import Production, make_scorer

        current = Model.three_unit(PRODUCTION)
        historical, _ = Model.inventory(current.manifest, manifest_selector=4)
        old = Model(historical, current.fields)
        self.assertEqual(old.id, current.id)
        self.assertEqual((old.profile.definition_key, current.profile.definition_key), ((3, 4), (3, 5)))
        cached = make_scorer(old, scorer_selector=4)
        cached.weights.rows(EMBED)
        manifest_changed = cached.requantize(current)
        scorer_changed = Production(old, previous_weights=cached.weights)
        self.assertEqual(cached.weights.definitions, (3, 4, 4))
        self.assertEqual(manifest_changed.weights.definitions, (3, 5, 4))
        self.assertEqual(scorer_changed.weights.definitions, (3, 4, 6))
        self.assertFalse(manifest_changed.weights.packed_fields)
        self.assertFalse(scorer_changed.weights.packed_fields)
        self.assertTrue(cached.requantize(old).weights.packed_fields)
        self.assertEqual(cached.weights.rows(EMBED), manifest_changed.weights.rows(EMBED))
        historical_manifest = Model(NACRE).manifest
        with self.assertRaisesRegex(ValueError, "historical manifest profile"):
            Model.inventory(historical_manifest)
        p, _ = Model.inventory(historical_manifest, manifest_selector=1)
        self.assertEqual(p.definition_key, (1, 1))
        d19, _ = Model.inventory(current.manifest, manifest_selector=3)
        self.assertEqual(d19.definition_key, (2, 3))

    def test_witness_manifests_and_patches(self):
        p = PRODUCTION
        old, new = Model(p), Model.three_unit()
        self.assertEqual(p.bounds, (549913472, 1810, 8666, 366742))
        self.assertEqual(old.genesis_minimum, old.size)
        self.assertEqual(p.active, 197898336)
        self.assertEqual(p.scale_count, 14428448)
        self.assertEqual(old.manifest[:9].hex(), "020000000002000010")
        self.assertEqual(old.id.hex(), "046941bc39e76d61c1ea2879d6c0afa04a71a82d04b19db05e50c30b384aede0")
        self.assertEqual(new.id.hex(), "60b8000e51fcc6dfbbca50640eb838e757f2e0d8e31d1bc6d8c497fdd5f0c092")
        self.assertEqual(sorted(new.fields), [(0, 0), (1687, 0), (1688, 0)])
        self.assertEqual(set(d.hex() for d in new.chunks), {
            "c3a27df89e887998e73946aeea6d01236bab72e547e2c5bacfe2bd581988d69a",
            "41532410bc999c81a08230425558e8439a6730438e9554e0b5687d6a4c5ef508"})
        self.assertEqual(sum(map(len, new.chunks.values())), 264192)
        decoded, lengths = Model.inventory(new.manifest, V2)
        self.assertEqual(decoded.config(), p.config())
        self.assertEqual(lengths, {d: len(v) for d, v in new.chunks.items()})

        net = u32(4) + u32(0)
        a = old.release(net, Z, 0)
        b = new.release(net, bytes([1]) * 32, 1)
        patch, missing = new.patch(old, a, b)
        self.assertEqual(patch[:2], V2)
        self.assertEqual(missing, sorted(new.chunks))
        transfers = {d: V1 + blob(raw) for d, raw in new.chunks.items()}
        self.assertEqual(old.install(patch, a, b, transfers, expected_format=V2).manifest, new.manifest)
        reverse, missing = old.patch(new, b, a)
        self.assertEqual(missing, [])
        self.assertEqual(new.install(reverse, b, a, {}).manifest, old.manifest)
        tiny = Model()
        other = tiny.release(net, bytes([2]) * 32, 2)
        reverse, missing = tiny.patch(new, b, other)
        self.assertEqual(reverse[:2], V1)
        self.assertEqual(new.install(reverse, b, other, {}).manifest, tiny.manifest)
        with self.assertRaises(ValueError):
            old.install(V1 + patch[2:], a, b, transfers)
        with self.assertRaises(ValueError):
            old.install(patch + b"x", a, b, transfers)
        with self.assertRaises(ValueError):
            old.install(patch[:-65] + b"\0", a, b, {})
        with self.assertRaises(ValueError):
            Model.inventory(Model(NACRE).manifest, V2)
        with self.assertRaises(ValueError):
            Model.inventory(Model(NACRE).manifest, V1, TINY.tag)
        with self.assertRaises(ValueError):
            Model.inventory(V2 + new.manifest[2:3].replace(b"\0", b"\1") + new.manifest[3:])

    def test_column_bands_and_staged_width(self):
        p = PRODUCTION
        mixed = p.grow(0, None, 768)
        self.assertEqual(mixed.bounds, (629212288, 1810, 9876, 405462))
        self.assertEqual(mixed.configs, p.configs)
        self.assertEqual(mixed.scale_count, 15667744)
        local = mixed.grow(1, -1, 768)
        self.assertEqual(local.layout[local.ordinals["mtp.eh_proj.weight"]].shape, (768, 1536))
        self.assertEqual(local.layout[local.ordinals["layers.0.hc_attn_fn"]].shape, (24, 2048))
        for name in ("embed_tokens.weight", "lm_head.weight"):
            t = p.layout[p.ordinals[name]]
            grown = mixed.layout[mixed.ordinals[name]]
            for coord, addr in [((31, 0), (0, 7936)), ((32, 0), (0, 8192)),
                                ((255, 255), (0, 65535)), ((255, 256), (605, 65280)),
                                ((256, 0), (1, 0)), ((256, 256), (606, 0)),
                                ((154879, 511), (1209, 65535))]:
                self.assertEqual(t.address(coord), addr)
                self.assertEqual(grown.address(coord), addr)
                self.assertEqual(t.inverse(*addr), coord)
                self.assertEqual(grown.inverse(*addr), coord)
            self.assertEqual(grown.address((256, 512)), (1211, 0))
        area = Region(0, ((254, 258), (254, 258)))
        t = p.layout[0]
        self.assertEqual([t.inverse(j, x) for j, a, b in area.runs(p) for x in range(a, b)],
                         [(r, c) for r in range(254, 258) for c in range(254, 258)])

    def test_documented_scale_shapes(self):
        configs = [
            (uniform_production(1024, 24, 3072, 640, 32, (16, 64), (8, 192, 192, 384, 256, 6, 128)),
             (1890409456, 2800, 29214, 1074428)),
        ]
        for e, expected in [(32, (10022888478, 5399, 153498, 5183300)),
                            (273, (67092685977, 36488, 1024334, 34710731)),
                            (834, (199939807956, 108857, 3051440, 103464170)),
                            (4213, (1000100993637, 544748, 15260903, 517987839))]:
            p = uniform_production(2048, 45, 6144, 896, e, (32, 128), (16, 256, 256, 768, 512, 8, 128))
            configs.append((p, expected))
        for p, expected in configs:
            with self.subTest(layers=p.n, experts=p.e):
                self.assertEqual(p.bounds, expected)

    def test_configuration_rejects_bad_fields(self):
        p = PRODUCTION
        cfg = p.configs[0]
        bad_blocks = (
            (0, replace(cfg, h=768)), (0, replace(cfg, h=513)), (0, replace(cfg, width=1537)),
            (0, replace(cfg, attention=(8, 65))), (0, replace(cfg, attention=(4, 128, 128, 256, 128, 4, 64))),
            (0, replace(cfg, slots=((0, True),))), (0, replace(cfg, bypass=True)),
            (3, replace(p.configs[3], slots=((0, True),) * 8)),
            (3, replace(p.configs[3], slots=tuple((i, i < 7) for i in range(8)))),
            (-1, replace(p.configs[-1], bypass=True)),
        )
        for layer, invalid in bad_blocks:
            with self.subTest(layer=layer, invalid=invalid):
                blocks = list(p.configs)
                blocks[layer] = invalid
                with self.assertRaises(ValueError):
                    Model(p.reconfigure(blocks))

    def test_format2_fixture_bytes_and_install(self):
        import json
        from reference.py.tests.fixtures.format2.generate import build

        directory = Path(__file__).parent / "fixtures" / "format2"
        fixtures = build()
        self.assertEqual(set(fixtures), {p.name for p in directory.iterdir() if p.suffix in (".nbe", ".json")})
        for name, raw in fixtures.items():
            with self.subTest(file=name):
                self.assertEqual(raw, (directory / name).read_bytes())

        metadata = json.loads(fixtures["index.json"])
        manifest = fixtures["before.manifest.nbe"]
        profile, _ = Model.inventory(manifest, V2, 0)
        source_fields = {}
        for n in (C, 512):
            raw = u32(0x3f800000) + bytes(4 * (n - 1))
            source_fields[H("chunk", raw)] = raw
        old = Model.restore(profile, manifest, source_fields)
        self.assertEqual(old.id.hex(), metadata["before"]["manifest"])
        for label, target in (("grow", "grown"), ("allocate", "changed")):
            patch = fixtures[f"{label}.patch.nbe"]
            missing = bytes.fromhex(metadata[label]["missing"])
            child = old.install(patch, patch[2:84], patch[84:166],
                                {missing: fixtures[f"{label}.chunk.nbe"]}, expected_format=V2, expected_profile=0)
            self.assertEqual(child.manifest, fixtures[f"{target}.manifest.nbe"])
            old = child

    def test_patch_round_trip_and_full_export_mapping(self):
        import json

        directory = Path(__file__).parent / "fixtures" / "format2"
        initial = (directory / "before.manifest.nbe").read_bytes()
        models = {"prepare": Model.three_unit(Model.inventory(initial)[0])}
        meta = json.loads((directory / "d21.index.json").read_bytes())

        def patch(label, name, model, missing):
            wire = (directory / f"d21.{label}.{name}.nbe").read_bytes()
            fields = {bytes.fromhex(x): (directory / f"d21.field.{x}.nbe").read_bytes() for x in missing}
            other = model.install(wire, wire[2:84], wire[84:166], fields, expected_format=V2)
            self.assertEqual(H("patch", wire).hex(), meta[label][name])
            return other

        for label, parent in (("prepare", "prepare"), ("batch", "batch"), ("release", "release"), ("rebase", "batch")):
            old = models[parent]
            row = meta[label]
            after = patch(label, "patch", old, row["missing"])
            self.assertEqual(after.manifest, (directory / f"d21.{label}.manifest.nbe").read_bytes())
            self.assertEqual(after.id.hex(), row["model"])
            self.assertEqual(patch(label, "reverse", after, row["reverse_missing"]).manifest, old.manifest)
            if label == "prepare":
                models["batch"] = after
            elif label == "batch":
                models["release"] = after
        grown = models["release"]
        wire = b"".join(grown.layer_map_parts())
        self.assertEqual(wire, (directory / "d21.batch.layers.nbe").read_bytes())
        r = Reader(wire)
        layers = r.varint()
        self.assertEqual(layers, 19)
        for layer in range(layers):
            cfg = grown.profile.configs[layer]
            self.assertEqual((r.uint(4), r.boolean()), (layer, cfg.bypass))
            self.assertEqual(tuple(r.items(lambda: (r.uint(4), r.boolean()), MAX_U32, 5)), cfg.slots)
        r.finish()
        first_row = b"".join(islice(grown.tensor_parts(EMBED), 4))
        self.assertEqual(first_row, u32(0x3f800000) + bytes(4*1023))
        tensors = {tensor.name: (key, tensor.shape) for key, tensor in grown.export_tensors()}
        self.assertEqual(tensors["layers.3.mlp.experts.256.down_proj.weight"],
                         ("model.language_model.layers.3.mlp.experts.7.down_proj.weight", (512, 544)))
        self.assertEqual(tensors["mtp.eh_proj.weight"], ("model.language_model.layers.18.eh_proj.weight", (1024, 2048)))
        self.assertEqual(tensors["lm_head.weight"], ("lm_head.weight", (V, 1024)))

    def test_chunked_indexes_across_nbe_boundaries(self):
        directory = Path(__file__).parent / "fixtures" / "format2"
        initial = (directory / "before.manifest.nbe").read_bytes()

        def pieces(raw):
            return (raw[i:i+127] for i in range(0, len(raw), 127))

        profile, lengths = Model.inventory_parts(pieces(initial), len(initial), V2, 0)
        old = Model.three_unit(profile)
        self.assertEqual(lengths, {d: len(v) for d, v in old.chunks.items()})
        with self.assertRaises(ValueError):
            Model.inventory_parts(pieces(initial[:-1]), len(initial))
        with self.assertRaises(ValueError):
            Model.inventory_parts(pieces(initial + b"\x00"), len(initial))
        patch = (directory / "d21.prepare.patch.nbe").read_bytes()
        source, target = patch[2:84], patch[84:166]
        transfer = {bytes.fromhex(f.name.split(".")[2]): f.read_bytes() for f in directory.glob("d21.field.*.nbe")}
        after = old.install_parts(pieces(patch), len(patch), source, target, transfer)
        self.assertEqual(after.manifest, (directory / "d21.prepare.manifest.nbe").read_bytes())
        parts, missing = after.patch_parts(old, source, target)
        self.assertEqual(b"".join(parts), patch)
        self.assertEqual(missing, sorted(after.chunks.keys() - old.chunks.keys()))
        with self.assertRaisesRegex(ValueError, "patch difference"):
            old.install_parts(pieces(patch[:-1] + bytes([patch[-1] ^ 1])), len(patch), source, target, transfer)

    def test_symbolic_widening_and_checked_overflow(self):
        h = (MAX_U32 // 256) * 256
        p = PRODUCTION.grow(0, None, h)
        self.assertGreater(p.bounds[3], 2**32)
        self.assertEqual(p.configs, PRODUCTION.configs)
        self.assertEqual(p.h * 4, 17179868160)
        main_h = (MAX_U32 // (4*256)) * 256
        p = p.grow(1, 3, main_h)
        with self.assertRaisesRegex(ValueError, "local h"):
            p.grow(1, 3, main_h + 256)
        with self.assertRaisesRegex(ValueError, "packed extent"):
            p.grow(3, 0, (MAX_U32 // 64)*64)
        with self.assertRaisesRegex(ValueError, "packed extent"):
            p.grow(5, 3, (MAX_U32 // 64)*64)
        cfg = replace(p.configs[3], width=MAX_U32//16*16)
        p = p.reconfigure((*p.configs[:3], cfg, *p.configs[4:]))
        tensor = p.layout[p.ordinals["layers.3.mlp.experts.0.up_proj.weight"]]
        coords = cfg.width - 1, main_h - 1
        position = tensor.address(coords)
        self.assertGreater(position[0], MAX_U32)
        self.assertEqual(tensor.inverse(*position), coords)
        region = Region(MAX_U32 + 17, ((1, 2),), None)
        self.assertEqual(Region.read(Reader(region.encode())), region)
        with self.assertRaises(ValueError):
            region.encode(V1)
        huge = replace(cfg, slots=tuple((slot, True) for slot in range(4096)))
        overflow = p.reconfigure((*p.configs[:3], huge, *p.configs[4:]))
        with self.assertRaisesRegex(ValueError, "02 manifest bounds"):
            overflow.bounds

    def test_full_fixed_layout_sizes(self):
        examples = (
            (PRODUCTION, (1810, 8666, 366742, 2678, 98144, 2199737025)),
            (uniform_production(2048, 45, 6144, 896, 32, (32, 128), (16, 256, 256, 768, 512, 8, 128)),
             (5399, 153498, 5183300, 8065, 296209, 40091805241)),
            (uniform_production(4096, 45, 12288, 2048, 288, (64, 128), (64, 256, 256, 1536, 512, 32, 128)),
             (38423, 4894921, 158710725, 63105, 2354706, 1283039656447)),
        )
        for p, expected in examples:
            regions = declared = payload = 0
            for tensor in p.tensors():
                router = ".mlp.gate." in tensor.name
                count = tensor.shape[0] if router else 1
                volume = prod(tensor.shape) // count
                slot = router or ".mlp.experts." in tensor.name
                size = len(Region(0, ((0, 1),)*len(tensor.shape), 0 if slot else None).encode())
                regions += count
                declared += count * (9 + size)
                payload += count * (1 + size + len(varint(volume)) + 4*volume)
            self.assertEqual((*p.bounds[1:], regions, 12 + len(varint(regions)) + declared,
                              51 + len(varint(regions)) + payload), expected)
