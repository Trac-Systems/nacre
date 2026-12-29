from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase

from reference.py.nacre_ref.edits import ADD_LAYER, CLEAR, ENABLE, Change, _forward, _limits, fixture
from reference.py.nacre_ref.model import EMBED, HEAD, NORM, T, Model, NACRE, PRODUCTION, TINY, Config
from reference.py.nacre_ref.nbe import H, Reader, V1, V2, Z, u32
from reference.py.nacre_ref.scorer import (
    A, M, P, COEFFICIENTS, INV, INVERSE, SCORER, Tiny, Work, ceilroot,
    direct, dot_terms, exp, kda_step, log, project, quantize, rn, route,
    sigmoid, visible, weight, zero_mix,
    INVERSE2, MODEL_WIDE, SCORER2, Probe, Production, ProductionWeights, key_norm,
    make_scorer, pool_selection, read_vector, rms2, scaled_dot, verify_generation, verify_guard_history,
    verify_item_history, ScoreArithmetic, _GenerationSession, _pack_field, Measurements, active_nonzero, delivery_score,
    _DIAGNOSTICS, _pack_geometry, sat, swiglu, SCORER_SELECTOR,
)
from reference.py.tests.test_edits import HALF, NEG_HALF, UNIT, nonzero_model, words_model
from reference.py.tests.test_model import uniform_production


class D21bScorer(TestCase):
    def test_delivery_nonzero_counts_respect_flags_packed_rows_and_groups(self):
        p = Config(e=9)
        cfg = list(p.configs)
        cfg[3] = replace(cfg[3], slots=tuple((slot, slot != 0) for slot in range(9)))
        p = Change(ADD_LAYER).transform(p.reconfigure(cfg))
        router = "layers.3.mlp.gate."
        small, big = 0x3c800000, 0x41800000
        writes = [
            (EMBED, (0, 0), UNIT),
            (HEAD, (0, 0), small), (HEAD, (0, 1), big),
            (NORM, (0,), 0x33800000), (NORM, (1,), UNIT),
            (router + "weight", (0, 0), UNIT), (router + "weight", (1, 0), UNIT),
            (router + "e_score_correction_bias", (0,), UNIT), (router + "e_score_correction_bias", (8,), UNIT),
            ("layers.0.mlp.down_proj.weight", (0, 0), small), ("layers.0.mlp.down_proj.weight", (0, 16), big),
            ("layers.0.self_attn.q_conv1d.weight", (0, 0, 0), small),
            ("layers.0.self_attn.q_conv1d.weight", (0, 0, 1), big),
            ("layers.3.mlp.experts.0.up_proj.weight", (0, 1), UNIT),
            ("layers.16.input_layernorm.weight", (0,), UNIT), ("mtp.hnorm.weight", (0,), UNIT),
        ]
        writes.extend((f"layers.3.mlp.experts.{slot}.up_proj.weight", (0, 0), UNIT) for slot in range(9))
        old = words_model(p, writes)
        enabled = Model(Change(ENABLE, 3, 0).transform(p), old.fields)
        cleared = Model(Change(CLEAR, 16).transform(enabled.profile), enabled.fields)
        models = (old, enabled, cleared)
        self.assertEqual(list(map(active_nonzero, models)), [15, 17, 18])
        lengths = dict(loss_lengths=(160,), graded_lengths=(3, 5))
        self.assertEqual(delivery_score(models, (1, 1), **lengths), 8400)
        self.assertEqual(delivery_score(models, (1, 0), **lengths), 5376)
        self.assertEqual(delivery_score(models, (0, 0), **lengths), 0)
        self.assertEqual(delivery_score((old, old, old), (1, 1), **lengths), 7560)

    def test_320b_packing_reserve_and_separate_measurements(self):
        p = uniform_production(4096, 45, 12288, 2048, 288, (64, 128), (64, 256, 256, 1536, 512, 32, 128))
        sizes = json.loads((Path(__file__).parent / "fixtures/format2/d21b.index.json").read_bytes())["320B"]
        work = Work(Model(p))
        self.assertEqual((work.service(32767), sum(work.panel().values())), (sizes["service"], sizes["panel"]))
        self.assertEqual(sizes["forward"], 36016135873782466)
        self.assertEqual(sizes["full_replace_work"], 35432006607805952)
        _forward(p, p, SimpleNamespace(work=sizes["forward"]), (), _limits(V2, 0), V2, parent_work=work)
        with self.assertRaisesRegex(ValueError, "forward"):
            _forward(p, p, SimpleNamespace(work=sizes["forward"] - 1), (), _limits(V2, 0), V2, parent_work=work)
        model = Model.three_unit(PRODUCTION)
        scorer = Production(model)
        timing = Measurements()
        self.assertEqual(timing.run("effective coefficients", active_nonzero, model), 2)
        score = timing.run("scoring", scorer.score, [0, 0], 1)
        self.assertEqual(score, scorer.score([0, 0], 1))
        self.assertEqual(set(timing.samples), {"effective coefficients", "scoring"})
        self.assertTrue(all(rows[0].elapsed_ns >= 0 and rows[0].peak_python_bytes is None
                            for rows in timing.samples.values()))
        memory = Measurements(memory=True)
        self.assertEqual(memory.run("scoring", scorer.score, [0, 0], 1), score)
        self.assertIsNone(memory.samples["scoring"][0].elapsed_ns)
        self.assertGreater(memory.samples["scoring"][0].peak_python_bytes, 0)


class RustD21bScorer(TestCase):
    def test_rust_routed_coefficient_counts(self):
        blocks = list(TINY.configs)
        blocks[1] = replace(blocks[1], slots=tuple((slot, slot != 0) for slot in range(12)))
        p = TINY.reconfigure(blocks)
        writes = [
            (EMBED, (0, 0), UNIT), (HEAD, (0, 0), UNIT), (HEAD, (0, 1), 0x3b800000),
            (NORM, (0,), 0x37000000), (NORM, (1,), 0x37010000),
            ("mtp.enorm.weight", (0,), 0x41800000),
            ("layers.1.mlp.shared_experts.gate_proj.weight", (0, 0), UNIT),
        ]
        for slot in range(12):
            writes.append(("layers.1.mlp.gate.weight", (slot, 0), UNIT))
            writes.extend((f"layers.1.mlp.experts.{slot}.gate_proj.weight", (0, col), UNIT)
                          for col in range(slot + 1))
        before = words_model(p, writes)
        after = Model(Change(ENABLE, 1, 0).transform(p), before.fields)
        for model, digest, count in (
            (before, "1b3734a3bbdcf8fcdb9c0deffb099eb9920c8879a1510a21075f13f26e610389", 58),
            (after, "15eb87ea8732c1f73daff6d2fb167750ea7f301a908dbaad19d6875d7cdc8053", 51),
        ):
            self.assertEqual(model.id.hex(), digest)
            self.assertEqual(active_nonzero(model), count)
            self.assertEqual(active_nonzero(model), count)

    def test_rust_versioned_field_key_and_packed_sizes(self):
        model = words_model(TINY, [(NORM, (0,), UNIT)])
        self.assertEqual(model.id.hex(), "560b115716143514439a0c98b6e0c96f904bcc752ea9b0bead206cc3a8960995")
        (ordinal, chunk), raw = next(iter(model.fields.items()))
        digest = H("chunk", raw)
        self.assertEqual(digest.hex(), "fe5c39b5b49c2addf66080dcec0e59a082418945928ba9abf0cc651314332a8f")
        tensor = model.profile.layout[ordinal]
        previous, _ = Model.inventory(model.manifest, manifest_selector=4)
        current = (*model.profile.definition_key, SCORER_SELECTOR)
        archived = (*previous.definition_key, 4)
        self.assertEqual((current, archived), ((3, 5, 6), (3, 4, 4)))
        geometry = _pack_geometry(model.profile, tensor.name)
        active = _pack_field(tensor, chunk, digest, raw, current, geometry)
        historical = _pack_field(tensor, chunk, digest, raw, archived, geometry)
        self.assertEqual(active, historical)
        self.assertIsNot(active, historical)
        self.assertIs(active, _pack_field(tensor, chunk, digest, raw, current, geometry))

        self.assertEqual((sum(map(len, model.fields.values())), max(map(len, model.fields.values()))), (64, 64))
        self.assertEqual(Work(model).packed_bytes, 6276822)
        # Reconstruct the Rust snapshot's code and scale footprint. It shares
        # zero fields of equal length within each tensor and stores each live
        # field separately. Python's sparse representation has its own costs.
        resident = 0
        for i, t in enumerate(model.profile.layout):
            zero_lengths = {t.length(j) for j in range(t.count) if (i, j) not in model.fields}
            live_lengths = [t.length(j) for j in range(t.count) if (i, j) in model.fields]
            resident += sum(n + 4*(n // t.group_width) for n in (*zero_lengths, *live_lengths))
        self.assertEqual(resident, 378582)


class ScorerVectors(TestCase):
    def test_kda_and_router_probability_domains(self):
        state = [[0] * 8 for _ in range(8)]
        basis = [A] + [0] * 7
        for g, beta in (([0] * 8, P + 1), ([0] * 8, -1), ([P] * 8, P)):
            with self.subTest(g=g[0], beta=beta), self.assertRaises(ScoreArithmetic):
                kda_step(state, basis, basis, basis, g, beta)
        for invalid in (-1, P + 1):
            scores = {**dict.fromkeys(range(8), P), 8: invalid}
            with self.subTest(score=invalid), self.assertRaises(ScoreArithmetic):
                route(scores, dict.fromkeys(scores, 0))

    def test_grown_kda_requires_initial_scale(self):
        for width in (128, 192):
            basis = [A] + [0] * (width - 1)
            args = ([[0] * width] * width, basis, basis, basis, [0] * width, P)
            with self.subTest(width=width):
                with self.assertRaises(ScoreArithmetic):
                    kda_step(*args)
                self.assertEqual(kda_step(*args, scale_index=64)[1][0], 134215680)

    def test_tiny_hidden_with_zero_head(self):
        name = "layers.0."
        writes = [(EMBED, (0, 0), UNIT), (NORM, (0,), UNIT),
                  (name + "post_attention_layernorm.weight", (0,), UNIT)]
        writes.extend((name + f"mlp.{proj}_proj.weight", (0, 0), UNIT)
                      for proj in ("gate", "up", "down"))
        scorer = Tiny(words_model(TINY, writes))
        self.assertEqual(scorer.forward(0), (273796, [262144] + [0] * 15, {}))
        self.assertEqual(scorer.predict([0]).logits, {})

    def test_tiny_scoring_reports_head_clamp(self):
        model = words_model(TINY, [(EMBED, (0, 0), UNIT), (NORM, (0,), 0x41800000),
                                   (HEAD, (0, 0), 0x41800000)])
        scorer = Tiny(model)
        counts = {}
        self.assertEqual(scorer.score([0, 0], 1, saturations=counts), scorer.score([0, 0], 1))
        self.assertEqual(counts[HEAD], 1)
        counts.clear()
        self.assertEqual(scorer.score([0, 0, 0], 2, saturations=counts), scorer.score([0, 0], 1))
        self.assertEqual(counts[HEAD], 1)

    def test_constants(self):
        for tag, wire, length, digest in [
            ("coefficients", COEFFICIENTS, 218, "c881be4b3fab29112e955f54fc5e7a69c9974445a7414898a928371e04a47342"),
            ("inverse-root", INVERSE, 26, "12f0d71a0b30d22dd65fd17b8300d0a9d13300c7b957883f8ba9aeb0d2da1e61"),
            ("scorer", SCORER, 70, "c3fb1c73ce71ddfc556ec997c20e45e8d600bc2d9942ec607b59d199c8bca845")]:
            assert len(wire) == length and H(tag, wire).hex() == digest
        assert list(INV.values()) == [759250125, 379625062, 268435456, 189812531, 94906266, 67108864]
        for n, v in INV.items():
            assert n * (2 * v - 1)**2 < 4 * P * P < n * (2 * v + 1)**2
        assert [exp(x) for x in (0, -P, -5 * P // 2, 16 * P, -33 * P)] == [
            1073741824, 395007542, 88138096, 9541388518514688, 0]
        assert [rn(x, 2) for x in (-5, -7)] == [-2, -4]

    def test_quantization(self):
        assert weight(1) == weight(0x80000000) == 0
        assert weight(0x3f800000) == M
        for word in (0x41800001, 0xc1800001, 0x7f800000, 0xff800000, 0x7fc00000):
            with self.assertRaises(ValueError):
                weight(word)
        assert direct([M, 0, -M]) == [A, 0, -A]
        assert quantize([M]) == (M, [127])
        assert 127**2 * M == 270599716864
        d, m, s = next(dot_terms([256 * A] * 64, [16 * M] * 64))
        assert d == 1032256 and d * m * s == 4648867736950958718976
        assert rn(d * m * s, 127**2 * M) == 17179869184
        assert project([(d, m, s)]) == 16777216
        assert 2 * 16129 * 4194305 == 135299890690
        assert project([(16129, 1, 4194305)] * 2) == 1
        assert project([(16129, 1, 4194304)] * 2) == 0
        assert rn(16129 * 4194305, 127**2 * A) == 64

    def test_kda_and_routing(self):
        assert zero_mix() == (536871986, P, 268435188)
        assert rn(4 * 268435188 * A, P) == A
        scores = {i:sigmoid(0) for i in reversed(range(12))}
        assert route(scores, dict.fromkeys(scores, 0)) == [(i, 335544320) for i in range(8)]
        assert visible(2051) == list(range(2051))
        assert visible(2052) == list(range(2048))
        state = [[0] * 8 for _ in range(8)]
        v = [A] + [0] * 7
        for expected, read in [(536862720, 11585), (558897580, 12060)]:
            k, q, state, out = kda_step(state, v, v, v, [-5 * P // 2] * 8, P // 2)
            assert k[0] == 1073725440 and q[0] == 379619269
            assert state[0][0] == expected == sum(map(sum, state))
            assert out == [read] + [0] * 7

    def test_model_bound_vectors(self):
        old = Model()
        edit = fixture(0)
        new, _ = edit.apply(old, 0, edit.declaration(0))
        uniform, sparse = Tiny(old), Tiny(new)
        assert uniform.dist(0).total == 166301133701120
        assert uniform.score([5, 6], 1) == 51326602525
        assert uniform.generate([42], 1) == ([0], 1)
        assert H("sample", Z + u32(0)).hex() == "80648afb9a12ccb9d0b40215b2110add7e48abec79d84b6a8abec985b537e6a8"
        assert uniform.generate([42], 2, Z) == ([112407, 119568], 1)
        start = V1 + old.id + b"\x01\x01" + u32(42)
        assert uniform.generation_vector([42], 1) == start + u32(1) + b"\0\0\1\1" + u32(0) + b"\1"
        assert uniform.generation_vector([42], 2, Z) == (
            start + u32(2) + b"\1" + Z + b"\0\1\2" + u32(112407) + u32(119568) + b"\1")
        d, h, logits = sparse.forward(0)
        assert d == ceilroot(268478406) == 16386
        assert h == [262112] + [0] * 15 and logits == {0: 262112}
        terms = list(dot_terms(h, sparse.head[0]))
        assert terms == [(16129, 262112, 16777216)]
        assert 16129 * 262112 * M == 70927432986656768
        dist = sparse.dist(0)
        assert dist.base == 19675873 and dist.total == 3048453276191
        assert log(dist.total) == 8742480877636
        assert sparse.score([0, 0], 1) == 34150315928
        assert sparse.score([0, 42], 1) == 51328087960
        assert uniform.score([0, 0], 1) - sparse.score([0, 0], 1) == 17176286597
        assert sparse.score([0, 42], 1) - uniform.score([0, 42], 1) == 1485435
        assert sparse.choices([0], [5, 4]) == ([0, 0], [P, P], 2 * P)
        assert sparse.choices([0], [0, 2]) == ([262112, 0], [P, 19675873], P + 19675873)
        assert sparse.generate([1], 2) == ([0, 0], 1)
        for scorer, digest in [
            (uniform, "6a17302e401e42c04fff867c6e50baa0d233a8296f76a8561b6a7ae40ba2bcbe"),
            (sparse, "ddcc85e565adf3b2f11c0f7be1bcfa9641536239932d8ba71a9aa62f1064a87a")]:
            wire = scorer.vector([0, 0], 1)
            assert len(wire) == 58 and wire[34:-8].hex() == "00020000000000000000010000000000"
            assert H("score-vector", wire).hex() == digest

    def test_work(self):
        w = Work(Model(NACRE))
        assert [w.position(i) for i in (1, 2051, 2052)] == [4031080190, 4227529982, 4227262814]
        assert w.panel() == dict(loss=1114811609888000, graded=529963066064896,
                                 generation=701951557445632, cold=164236232359936)
        cost = sum(w.panel().values())
        assert cost == 2510962465758464
        assert 940 * 160 + 60 * 2048 == 273280
        assert 273280 + 512 * 256 + 28 * 256 + 4 * 8192 == 444288
        assert 4 * cost + 4096 * 2**30 == 10048247909544960
        assert 5 * cost + 4096 * 2**30 == 12559210375303424
        assert 12600000000000000 - 5 * cost - 4096 * 2**30 == 40789624696576
        assert 384521484375 * 2 * 16384 == 12600000000000000
        assert w.bounty_reserve() == 181356537864192
        assert w.bounty_reserve() * 4 == 725426151456768

    def test_choice_limits(self):
        from reference.py.nacre_ref.scorer import choice_batch, read_case
        from reference.py.nacre_ref.nbe import Reader
        jobs = [(range(64), range(32))] * 65536
        assert choice_batch(jobs) == 4194304
        jobs[-1] = (range(65), range(32))
        with self.assertRaises(ValueError):
            choice_batch(jobs)
        case = bytes.fromhex("0200020000000001000000")
        assert read_case(Reader(case)) == (2, [], [0, 1])
        assert read_case(Reader(case[:1]+b"\x01"+u32(0)+case[2:])) == (2, [0], [0, 1])
        with self.assertRaises(ValueError):
            read_case(Reader(bytes.fromhex("020021") + bytes(33*4)))
        for job in (([], [0, 1]), ([0], range(33))):
            with self.assertRaises(ValueError):
                choice_batch([job])


class ProductionScorerVectors(TestCase):
    def test_generation_work_requires_output_allowance(self):
        work = Work(Model(PRODUCTION))
        with self.assertRaisesRegex(ValueError, "generation work"):
            work.generation(1, 0)
        self.assertEqual(work.generation(1, 1), work.position(1) + 64 * work.position(2))
        self.assertEqual(work.generation(T - 1, 1), work.prefix(T - 1) + 64 * work.position(T))
        with self.assertRaisesRegex(ValueError, "generation work"):
            work.generation(T, 1)

    def test_sparse_diagnostics_count_zero_weight_similarity(self):
        name = "layers.3.self_attn."
        model = words_model(PRODUCTION, [
            (EMBED, (0, 0), UNIT), ("layers.3.input_layernorm.weight", (0,), UNIT),
            (name + "q_a_proj.weight", (0, 0), UNIT),
            (name + "q_a_layernorm.weight", (0,), UNIT),
            (name + "indexer.wq_b.weight", (0, 0), 0x41400000),
            (name + "indexer.k_norm.bias", (0,), 0x41800000),
        ])
        scorer = Production(model)
        full = scorer.session((Probe(3, 3, "pool.score", (0,)),), full_diagnostics=True)
        self.assertEqual(scorer._score([0] * 5, 1, full), 205306410100)
        self.assertEqual(full.probe_results()[0].value, 0)
        self.assertEqual(full.saturations, {name + "mla": 1})

    def test_shortcut_diagnostics_are_partial(self):
        name = "layers.0.self_attn."
        model = words_model(PRODUCTION, [
            (EMBED, (0, 0), UNIT), ("layers.0.input_layernorm.weight", (0,), UNIT),
            (name + "q_proj.weight", (0, 0), 0x41800000),
        ])
        scorer = Production(model)
        fast, full = scorer.session(), scorer.session(full_diagnostics=True)
        self.assertEqual(scorer._score([0, 0], 1, fast), scorer._score([0, 0], 1, full))
        self.assertFalse(fast.saturations_complete)
        self.assertEqual(fast.saturations, {})
        self.assertTrue(full.saturations_complete)
        self.assertEqual(full.saturations, {name + "kda": 1})

    def test_pack_cache_respects_packed_segment_boundaries(self):
        name = "layers.3.self_attn.kv_b_proj.weight"
        blocks = list(PRODUCTION.configs)
        a, _, _, q, k, j, i = blocks[3].attention
        blocks[3] = replace(blocks[3], attention=(a, 192, 128, q, k, j, i))
        before = Production(words_model(PRODUCTION.reconfigure(blocks), [(name, (128, 0), UNIT)]))
        blocks[3] = replace(blocks[3], attention=(a, 128, 192, q, k, j, i))
        model = words_model(PRODUCTION.reconfigure(blocks), [(name, (128, 0), UNIT)])
        self.assertEqual(before.weights.tensors[name], model.profile.layout[model.profile.ordinals[name]])
        previous = before.weights.rows(name)
        after = before.requantize(model)
        self.assertEqual(len(after.weights.packed_fields), 0)
        current = after.weights.rows(name)
        self.assertEqual(current, previous)
        self.assertIsNot(current[128][0][2], previous[128][0][2])
        self.assertIs(current[128][0][2], Production(model).weights.rows(name)[128][0][2])

    def test_dense_width_at_and_above_token_limit(self):
        ids = [0, 1, 2]
        for width in (1_048_576, 1_048_592):
            with self.subTest(width=width):
                blocks = list(PRODUCTION.configs)
                blocks[0] = replace(blocks[0], width=width)
                p = PRODUCTION.reconfigure(blocks)
                scorer = Production(words_model(p, [(NORM, (0,), UNIT)]))
                self.assertEqual(scorer.score(ids, 1), 102_653_205_050)
                self.assertEqual(scorer._score(ids, 1, scorer.session(full_diagnostics=True)),
                                 102_653_205_050)

    def test_swiglu_above_token_limit(self):
        zeros = [0] * 1_048_592
        self.assertEqual(swiglu(zeros, zeros), zeros)

    def test_production_q_and_o_project_with_grown_kda_axis(self):
        p = PRODUCTION.grow(2, 0, 16_385)
        weights = ProductionWeights(Model(p))
        for name, rows, columns in (("q_proj.weight", 1_048_640, 512),
                                    ("o_proj.weight", 512, 1_048_640)):
            name = "layers.0.self_attn." + name
            self.assertEqual(weights.tensors[name].shape, (rows, columns))
            self.assertEqual(weights.project(name, [0] * columns), [0] * rows)

    def test_sparse_saturation_count_at_full_context(self):
        counts = Production(Model(PRODUCTION)).session().saturations
        module = "layers.3.self_attn.mla"
        context = _DIAGNOSTICS.set([counts, module, True])
        try:
            for visible in range(1, T):
                counts[module] += (visible // 4) * 16_384 * 8_193
            self.assertEqual(counts[module], 18_448_925_496_189_124_608)
            self.assertGreater(counts[module], (1 << 64) - 1)
            self.assertEqual(sat(256 * A + 1), 256 * A)
            self.assertEqual(counts[module], 18_448_925_496_189_124_609)
        finally:
            _DIAGNOSTICS.reset(context)

    def test_probes_with_grown_hidden_and_kda_coordinates(self):
        p = PRODUCTION.grow(0, None, 8_448).grow(2, 0, 257).grow(3, 1, 1_088)
        probes = (
            Probe(0, MODEL_WIDE, "embedding", (8_192,)),
            Probe(0, MODEL_WIDE, "hidden", (8_192,)),
            Probe(0, 0, "kda.state", (256, 0, 0)),
            Probe(0, 1, "kda.state", (0, 1_024, 1_024)),
        )
        scorer = Production(Model(p))
        session = scorer.session(probes)
        self.assertEqual(scorer._score([0, 1], 1, session), 51_326_602_525)
        self.assertEqual(session.probe_results(), probes)

    def test_paired_definitions_and_witness_vectors(self):
        self.assertEqual(len(INVERSE2), 34)
        self.assertEqual(H("inverse-root", INVERSE2).hex(),
                         "7d855b2f4272f416ccd5ce338552a8b987e86c73d30cc3b31284c9f44088d8ff")
        self.assertEqual(H("scorer", SCORER2).hex(),
                         "d31780313d50887a8d548025c54e073dcf69203149cab47113df7ce5322638cd")
        zero = make_scorer(Model(PRODUCTION), SCORER2)
        units = make_scorer(Model.three_unit(), SCORER2)
        with self.assertRaises(ValueError):
            make_scorer(Model(PRODUCTION), SCORER)
        with self.assertRaises(ValueError):
            make_scorer(Model(), SCORER2)
        self.assertEqual(zero.predict([1]).total, 166301133701120)
        self.assertEqual(zero.score([1, 0], 1), 51326602525)
        self.assertEqual(zero.generate([42], 2, Z), ([112407, 119568], 1))
        self.assertEqual(units.predict([0]).logits, {0: 1478983})
        self.assertEqual(units.score_batch([([0, 0], 1), ([0, 1], 1)]), [0, 96926629888])
        self.assertEqual(units.choices_batch([([0], [1, 0])]), [([0, 1478983], [0, P], P)])
        for scorer, digest in (
            (zero, "97d4362ac1e08377a00fe1caea3693d181ea09378dffbc60a0f61f74d8750183"),
            (units, "6842a24fc52e56dfe7d7279ccf30e4db4794c0ff7bf9f5640c2ead034540e965"),
        ):
            wire = scorer.vector([0, 0], 1)
            self.assertEqual(len(wire), 58)
            self.assertEqual(H("score-vector", wire).hex(), digest)

    def test_group_geometry_and_integer_divisors(self):
        p = Config(e=8).grow(0, None, 768)
        changes = [(0, UNIT), (1, HALF), (63, NEG_HALF), (64, HALF), (255, HALF),
                   (256, UNIT), (257, NEG_HALF), (511, NEG_HALF), (512, HALF)]
        model = words_model(p, [(name, (256, c), v) for name in (EMBED, HEAD) for c, v in changes])
        weights = ProductionWeights(model)
        xs, ws = [0] * p.h, [0] * p.h
        for col, word in changes:
            xs[col], ws[col] = (1 + col % 331) * A, weight(word)
            xs[col] = min(xs[col], 256 * A)
        direct_row = [x for i in range(0, p.h, 64) for x in direct(ws[i:i + 64])]
        self.assertEqual(weights.direct(EMBED, 256), direct_row)
        self.assertEqual(weights.project_rows(HEAD, xs), {256: project(dot_terms(xs, ws))})
        self.assertEqual(list(weights.rows(HEAD)), [256])
        self.assertEqual(rms2([A] + [0] * 767, [A], 512), [1478983])
        first = [A] + [0] * 63
        self.assertEqual(key_norm(first + [3 * A] * 64, [A] * 128, [0] * 64 + [A] * 64),
                         key_norm(first, [A] * 64, [0] * 64) + [A] * 64)
        self.assertEqual(scaled_dot([A, A], [A, A], 64), A // 4)
        self.assertEqual(p.layout[p.ordinals["layers.3.mlp.experts.0.down_proj.weight"]].group_width, 16)
        self.assertEqual(p.layout[p.ordinals["layers.0.self_attn.q_conv1d.weight"]].group_width, 4)
        self.assertEqual(p.layout[p.ordinals["mtp.self_attn.indexer.index_kpool_compress_ape"]].group_width, 1)
        v = [A] + [0] * 63
        k, q, state, out = kda_step([[0] * 64] * 64, v, v, v, [-5 * P // 2] * 64, P // 2, scale_index=64)
        self.assertEqual((k[0], q[0], state[0][0], out[0]), (1073725440, 134215680, 536862720, 4096))

    def test_saturation_diagnostics_are_session_local(self):
        p = Config(e=8)
        model = words_model(p, [(EMBED, (0, 0), UNIT), (NORM, (0,), 0x41800000), (HEAD, (0, 0), UNIT)])
        scorer = Production(model)
        first, second = scorer.session(), scorer.session()
        self.assertEqual(first.step(0).logits, {0: 256 * A})
        self.assertEqual(first.saturations, {NORM: 1})
        self.assertEqual(second.step(1).logits, {})
        self.assertEqual(second.saturations, {})

    def test_clean_and_incremental_packs(self):
        p = Config(e=8)
        unchanged = [(EMBED, (0, 256), HALF), (HEAD, (0, 0), HALF), (NORM, (0,), UNIT)]
        before = Production(words_model(p, [(EMBED, (0, 0), UNIT), *unchanged]))
        pinned = before.session()
        baseline = pinned.step(0).logits
        after = words_model(p, [(EMBED, (0, 0), NEG_HALF), *unchanged])
        incremental, clean = before.requantize(after), Production(after)
        self.assertEqual(incremental.predict([0]).logits, clean.predict([0]).logits)
        self.assertNotEqual(clean.predict([0]).logits, baseline)
        self.assertEqual(pinned.step(0).logits, baseline)
        tensor = p.layout[p.ordinals[EMBED]]
        old_fields, new_fields = before.weights.packed_fields, incremental.weights.packed_fields
        self.assertIs(old_fields[tensor, 605], new_fields[tensor, 605])
        self.assertIsNot(old_fields[tensor, 0], new_fields[tensor, 0])
        full = clean.session(full_diagnostics=True)
        self.assertEqual(full.step(0).logits, incremental.predict([0]).logits)

    def test_recurrent_sparse_routing_and_draft_probes(self):
        scorer = Production(nonzero_model())
        tags = (
            Probe(0, 0, "kda.state", (1, 1, 1)), Probe(1, 0, "kda.state", (1, 1, 1)),
            Probe(0, 0, "attn.mix", (0, 1)), Probe(3, 3, "pool.id", (0,)),
            Probe(3, 3, "pool.score", (0,)), Probe(3, 3, "router.id", (0,)),
            Probe(3, 3, "router.weight", (0,)), Probe(0, MODEL_WIDE, "embedding", (70,)),
            Probe(0, MODEL_WIDE, "hidden", (0,)), Probe(1, MODEL_WIDE, "logit", (32,)),
            Probe(2, MODEL_WIDE, "nll", ()),
        )
        tokens = [0, 1, 0, 1, 0]
        vector = scorer.vector(tokens, 1, tags)
        digest, case, probes, answer = read_vector(vector)
        self.assertEqual(digest, scorer.model.id)
        self.assertEqual(case, (0, tokens, 1))
        self.assertEqual(answer, (0, scorer.score(tokens, 1)))
        values = [p.value for p in probes]
        self.assertGreater(values[0], 0)
        self.assertGreater(values[1], values[0])
        self.assertNotEqual(values[2], zero_mix()[2])
        self.assertEqual(values[3], 0)
        self.assertGreater(values[4], 0)
        self.assertEqual(values[5], 7)
        self.assertGreater(values[6], 0)
        self.assertEqual(values[7], A)
        self.assertGreater(values[8], 0)
        self.assertLess(values[9], 0)
        self.assertGreaterEqual(values[10], 0)
        self.assertEqual(scorer.vector(tokens, 1, probes), vector)
        self.assertEqual(pool_selection([0] * 512, 3)[1], list(range(2051)))
        self.assertEqual(pool_selection([0] * 513, 0)[1], list(range(2048)))
        ranked, positions = pool_selection([0] * 512 + [1], 1)
        self.assertEqual(ranked[:3], [512, 0, 1])
        self.assertEqual(positions[-5:], list(range(2048, 2053)))

        draft_probe = (Probe(3, scorer.p.n, "pool.id", (0,)),)
        session = scorer.session(draft_probe)
        resumed = []
        for token, other in zip(tokens, tokens[1:]):
            session.step(token)
            resumed.append(session.draft(other).logits)
        self.assertEqual(resumed, [d.logits for d in scorer.draft(tokens)])
        self.assertEqual(session.probe_results()[0].value, 0)
        self.assertEqual(scorer.draft([0, 0])[0].logits, scorer.draft([0, 1])[0].logits)

    def test_vector_and_job_rejections(self):
        scorer = Production(Model.three_unit())
        choice = scorer.choice_vector([0], [1, 0], (
            Probe(0, MODEL_WIDE, "mass", (0,)), Probe(0, MODEL_WIDE, "sum", ())))
        self.assertEqual(read_vector(choice)[-1], (2, [0, P], P))
        self.assertEqual(read_vector(scorer.generation_vector([0], 2))[-1], (1, [0, 0], 1))
        failure = V1 + scorer.model.id + bytes.fromhex("0200020000000001000000") + b"\0\3\0"
        self.assertEqual(read_vector(failure)[-1], (3, 0))
        for bad in (choice + b"\0", choice[:-1], failure[:-1] + b"\3"):
            with self.assertRaises(ValueError):
                read_vector(bad)
        for probe in (Probe(0, MODEL_WIDE, "logit", (154880,)),
                      Probe(1, MODEL_WIDE, "hidden", (0,)),
                      Probe(0, 3, "kda.state", (0, 0, 0)),
                      Probe(0, MODEL_WIDE, "unknown", ())):
            with self.subTest(probe=probe), self.assertRaises(ValueError):
                scorer.vector([0, 0], 1, (probe,))
        with self.assertRaises(ValueError):
            scorer.score_batch([([0, 1], 1), ([1], 1)])
        with self.assertRaises(ValueError):
            scorer.generate([0], 1, b"")
        with self.assertRaises(ValueError):
            scorer.predict([])

    def test_panel_and_single_item_work(self):
        p = PRODUCTION
        work = Work(Model(p))
        self.assertEqual([work.position(i) for i in (1, 2051, 2052)], [210436448, 219931488, 219919552])
        for n in (1, 4, 33, 2047, 2051, 2052, 2057, 8192):
            self.assertEqual(work.prefix(n), sum(work.position(i) for i in range(1, n + 1)))
        self.assertEqual(work.cold, 9011284500480)
        panel = sum(work.panel().values())
        self.assertEqual(panel, 131437182843904)
        self.assertEqual([work.item(i, [256]) for i in (0, 6, 7, 17, 24)],
                         [9045013228800, 9451967324160, 9065307383808, 9932709144576, 11716364001280])
        self.assertEqual(2 * work.item(24), 23432728002560)
        self.assertEqual(4000 * work.prefix(251), 211859367552000)
        self.assertEqual(4 * panel + 4096 * 2**30, 530146777886720)
        self.assertEqual(5 * panel + 4096 * 2**30, 661583960730624)
        self.assertEqual(2 * panel + 4095 * 2**30, 267271338457088)

        mixed = Work(Model(p.grow(0, None, 768)))
        mixed_panel = sum(mixed.panel().values())
        self.assertEqual(mixed_panel, 156006672432128)
        self.assertEqual(panel + mixed_panel + 1212 * 2**30, 288745230366720)
        historical = mixed.cold + mixed.prefix(32767)
        self.assertEqual(historical, 18964578127264)
        self.assertEqual(2 * mixed_panel + 2**30 + historical, 330978996733344)
        wide = Model(Config(h=768))
        self.assertEqual(wide.size, 824008064)
        self.assertEqual(sum(Work(wide).panel().values()), 192232104852480)
        for config, active, expected in (
            (uniform_production(1024, 24, 3072, 640, 32, (16, 64), (8, 192, 192, 384, 256, 6, 128)),
             669724240, 431576870079744),
            (uniform_production(2048, 45, 6144, 896, 32, (32, 128), (16, 256, 256, 768, 512, 8, 128)),
             3946822654, 2510962469018880),
        ):
            self.assertEqual(config.active, active)
            self.assertEqual(sum(Work(Model(config)).panel().values()), expected)


class D21Scorer(TestCase):
    def test_kda_wide_channel_reads_keep_signed_state(self):
        channels = 1280
        x = 256*A
        qk = [0]*(channels-1) + [x]
        old = -((256*1048576)*P - 1)
        state = [[0]]*(channels-1) + [[old]]
        k, q, result, out = kda_step(state, qk, qk, [x], [0]*channels, P, scale_index=64)
        unit = x*P//(x + 1)
        memory = rn(unit*old, P)
        want = old + rn(unit*(16384*x - memory), P)
        self.assertEqual((k[-1], q[-1], result[-1]), (unit, rn(unit, 8), [want]))
        self.assertEqual(out, [rn(q[-1]*want, P*16384)])
        self.assertTrue(all(row == [0] for row in result[:-1]))
        state[-1] = [1 << 63]
        with self.assertRaisesRegex(ScoreArithmetic, "KDA state"):
            kda_step(state, qk, qk, [x], [0]*channels, P, scale_index=64)

    def test_check_prices_use_causal_sums_and_one_packed_load(self):
        examples = (
            (PRODUCTION, 607627264),
            (uniform_production(2048, 45, 6144, 896, 32, (32, 128), (16, 256, 256, 768, 512, 8, 128)),
             11147646102),
            (uniform_production(4096, 45, 12288, 2048, 288, (64, 128), (64, 256, 256, 1536, 512, 32, 128)),
             360387155158),
        )
        for profile, packed in examples:
            w = Work(Model(profile))
            self.assertEqual(w.packed_bytes, packed)
            warm = sum(q*w.prefix(n) for n, q in ((160, 30), (2048, 2), (256, 16), (8256, 1)))
            self.assertEqual(w.check_endpoint(), warm + 500*packed)
            self.assertEqual(w.check_endpoint((0, 0, 0, 2), check_load=1), 2*w.prefix(8256) + packed)
            self.assertEqual(w.check_item(17), w.prefix(320) + 500*packed)
            self.assertEqual(w.check_item(24), w.prefix(8256) + 500*packed)
            self.assertEqual(w.check_item(8, (110, 75)), w.prefix(110) + w.prefix(75) + 500*packed)
            self.assertEqual(w.check_auxiliary((160, 32767)), w.prefix(160) + w.prefix(32767) + 500*packed)
            self.assertEqual(w.service(32767), w.prefix(32767) + w.cold)
            self.assertGreater(w.generation(8192, 64), w.prefix(8256))
        with self.assertRaisesRegex(ValueError, "work overflow"):
            w.check_endpoint(check_load=2**128 - 1)

    def test_teacher_forced_generation_rejects_bad_ids_and_terminal_reason(self):
        for scorer in (Tiny(Model()), Production(Model.three_unit())):
            for seed in (None, Z):
                ids, reason = scorer.generate([0], 3, seed)
                self.assertTrue(verify_generation(scorer, [0], 3, ids, reason, seed))
                for bad, match in (([(ids[0] + 1) % 154880, *ids[1:]], "generated ID 0"),
                                   (ids[:-1], "missing"), (ids + [0], "extra")):
                    with self.assertRaisesRegex(ValueError, match):
                        verify_generation(scorer, [0], 3, bad, reason, seed)
                with self.assertRaisesRegex(ValueError, "generation reason"):
                    verify_generation(scorer, [0], 3, ids, 1 - reason, seed)
        stop = 154820
        p = PRODUCTION
        m = words_model(p, [(EMBED, (0, 0), UNIT), (NORM, (0,), UNIT), (HEAD, (stop, 0), UNIT)])
        scorer = Production(m)
        self.assertEqual(scorer.generate([0], 3), ([stop], 0))
        self.assertTrue(verify_generation(scorer, [0], 3, [stop], 0))
        with self.assertRaisesRegex(ValueError, "extra"):
            verify_generation(scorer, [0], 3, [stop, 0], 0)

    def test_guard_history_checks_failures_and_scripted_replies(self):
        from reference.py.nacre_ref.catalog import SUFFIX, action, reference, state, tokens
        from reference.py.nacre_ref.exam import generation
        from reference.py.nacre_ref.nbe import seq, string, u8

        prefix = tokens(SUFFIX) + u8(1)
        ordinary = prefix + u8(0) + seq([tokens((0,))])
        draw = SimpleNamespace(seed=Z, pool=Z, jobs=[(17, 0, ordinary)])
        scorer = Tiny(Model())
        claimed = [0]*64
        row, trace = verify_item_history(scorer, draw, 0, claimed)
        self.assertEqual(row, (0, []))
        self.assertEqual(trace["failure"], "missing-stop")
        forged = [1, *claimed[1:]]
        fake = SimpleNamespace(generate=lambda *_: (forged, 1))
        self.assertEqual(generation(draw, 17, 0, ordinary, fake)[0], row)
        with self.assertRaisesRegex(ValueError, "generated ID 0"):
            verify_guard_history(scorer, draw, 17, 0, ordinary, forged)

        nodes, history, preceding = [], [], tuple(SUFFIX)
        expected = {}
        for i, name in enumerate(("a", "b", "c")):
            reply = (154845, i, 154846, *SUFFIX) if i < 2 else ()
            path = u8(i + 1 if reply else 255) + tokens(reply)
            nodes.append(seq([string(name) + seq([]) + action(i, i + 1) + path + reference(name, True)]))
            output = (154843, ord(name) - 33, 154844, 154829 if i < 2 else 154820)
            for pos, token in enumerate(output):
                expected[preceding + output[:pos]] = pos, token
            preceding += output + reply
            history.extend(output)
        tool = prefix + u8(2) + state([0], [3], 0) + seq(nodes)

        def checker(ids):
            context = []

            def step(token):
                context.append(token)

                def choose(seed, pos):
                    actual_pos, expected_id = expected[tuple(context)]
                    self.assertEqual(pos, actual_pos)
                    self.assertEqual(len(seed), 32)
                    return expected_id

                return SimpleNamespace(choose=choose)

            return _GenerationSession(step, ids)

        scripted = SimpleNamespace(generation_checker=checker)
        _, trace = verify_guard_history(scripted, draw, 20, 1, tool, history)
        self.assertEqual(trace["failure"], "wrong-stop")
        self.assertEqual(len(trace["continuations"]), 2)
        with self.assertRaisesRegex(ValueError, "extra"):
            verify_guard_history(scripted, draw, 20, 1, tool, history + [0])

    def test_live_rescore_and_clean_pack_match_the_committed_vectors(self):
        directory = Path(__file__).parent / "fixtures" / "format2"
        initial = (directory / "before.manifest.nbe").read_bytes()
        root = Model.three_unit(Model.inventory(initial)[0])
        from reference.py.nacre_ref.edits import Edit, footprint

        def data(name):
            return (directory / f"d21.{name}.nbe").read_bytes()

        signed = data("prepare.declaration")
        live, _ = Edit.decode(data("prepare.payload")).apply(root, 41, signed)
        locks, _ = footprint(signed, root.profile, 41)
        edit = Edit.decode(data("rebase.payload"), capacity_exponent=1)
        after, _ = edit.apply(live, 41, data("rebase.declaration"), capacity_exponent=1,
                              anchor=root.profile, intervening=(locks,))
        first = Production(live)
        rebuilt = Production(after)
        incremental = first.requantize(after)
        self.assertEqual(first.vector([0, 0], 1), data("live.loss"))
        self.assertEqual(incremental.vector([0, 0], 1), data("rebase.loss"))
        self.assertEqual(rebuilt.vector([0, 0], 1), data("rebase.loss"))
        self.assertEqual(rebuilt.generation_vector([0], 3, Z), data("rebase.generation"))
        draw = SimpleNamespace(seed=Z, pool=Z, jobs=[(17, 0, data("guard.input"))])
        for label in ("guard.history", "guard.forged"):
            reader = Reader(data(label))
            history = reader.items(lambda: reader.uint(4), 64, 4)
            reader.finish()
            if label == "guard.history":
                self.assertEqual(verify_item_history(first, draw, 0, history)[1]["failure"], "missing-stop")
            else:
                with self.assertRaisesRegex(ValueError, "generated ID 0"):
                    verify_item_history(first, draw, 0, history)
