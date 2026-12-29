from dataclasses import replace
from os import environ
from unittest import TestCase

from reference.py.nacre_ref.catalog import Catalog, QUOTAS, SUFFIX, action, cells, state, tokens
from reference.py.nacre_ref.exam import (Scores, draw_key, grade, guard_prompt, paired_test, pick,
                                         random_word, read_guard, stage_fixture)
from reference.py.nacre_ref.guards import fixture_text, pinned_decoder
from reference.py.nacre_ref.model import V
from reference.py.nacre_ref.nbe import H, Reader, V1, V2, Z, option, seq, string, u8, u32
from reference.py.nacre_ref.records import Records
from reference.py.nacre_ref.scorer import F
from reference.py.nacre_ref.staging import TAGS, _catalog
from reference.py.tests.trace_fixtures import archived_trace


def archived_exam_catalog():
    rows = archived_trace("00-genesis.json")["objects"]
    kinds = {TAGS[k]: k for k in range(24, 31)}
    genesis = next(row["inputs"] for row in rows if row["type"] == "Genesis")
    objects = {(kinds[row["tag"]], bytes.fromhex(row["id"])): bytes.fromhex(row["nbe"])
               for row in rows if row["tag"] in kinds}
    return bytes.fromhex(genesis["pool"]), bytes.fromhex(genesis["guards"]), objects


def replace_loss_bucket(pool, suites, objects, edit):
    """Recommit a kind-0 bucket with its original single-shard layout."""
    data = objects.copy()
    r = Reader(data[30, pool])
    r.version(V2)
    assert r.take(3) == bytes(3) and r.count(7) == 7
    before = r.pos
    assert r.uint(1) == 0
    r.uint(4)
    assert r.count(1024, 32) == 1
    shard = Reader(data[28, r.take(32)])
    shard.version(V2)
    assert shard.uint(1) == 0
    entries = shard.items(lambda: (shard.take(32), shard.take(32)), 1024, 64)
    entries = sorted(edit(entries, data))
    raw = V2 + u8(0) + seq(family + problem for family, problem in entries)
    digest = H(TAGS[28], raw)
    data[28, digest] = raw
    raw = r.data[:before] + u8(0) + u32(len(entries)) + seq([digest]) + r.data[r.pos:]
    digest = H(TAGS[30], raw)
    data[30, digest] = raw
    return digest, suites, data


def replace_first_suite_problem(pool, suites, objects, kind, edit):
    """Recommit a single edited archived problem through the suite and pool roots."""
    objects = objects.copy()

    def replace_object(tag, old, raw):
        del objects[tag, old]
        digest = H(TAGS[tag], raw)
        objects[tag, digest] = raw
        return digest

    suite_list = Reader(objects[29, suites])
    suite_list.version(V2)
    buckets = suite_list.count(18)
    for _ in range(buckets):
        bucket_kind = suite_list.uint(1)
        suite_list.uint(4)
        assert suite_list.count(1024, 32) == 1
        shard_offset = suite_list.pos
        shard_id = suite_list.take(32)
        if bucket_kind == kind:
            break
    assert bucket_kind == kind

    shard = Reader(objects[28, shard_id])
    shard.version(V2)
    assert shard.uint(1) == kind and shard.count(1024, 64) > 0
    family = shard.take(32)
    problem_offset = shard.pos
    problem_id = shard.take(32)
    problem = Reader(objects[27, problem_id])
    problem.version(V2)
    assert problem.take(32) == family
    problem.items(lambda: problem.take(32), 4096, 32, True)
    assert problem.uint(1) == kind
    problem_id = replace_object(27, problem_id, problem.data[:problem.pos] + edit(problem.data[problem.pos:]))
    shard_id = replace_object(28, shard_id, shard.data[:problem_offset] + problem_id + shard.data[shard.pos:])
    new_suites = replace_object(29, suites, suite_list.data[:shard_offset] + shard_id + suite_list.data[suite_list.pos:])
    assert objects[30, pool][-32:] == suites
    new_pool = replace_object(30, pool, objects[30, pool][:-32] + new_suites)
    return new_pool, new_suites, objects


def catalog_conformance_cases():
    def one_step(goal=1, winner=1, unknown=None):
        options = [u32(i) + action(0, goal if i == winner else 0) + u8(255) + tokens([])
                   for i in (1, 2, 3)]
        return string("aa") + tokens([10]) + state([0], [goal], 0) + option(unknown) + seq([seq(options)])

    def replace_tag(body, old, new):
        assert body.count(string(old)) == 1
        return body.replace(string(old), string(new))

    def undecodable_prompt(body):
        r = Reader(body)
        prompt = r.items(lambda: r.uint(4), 256, 4)
        assert tuple(prompt[-3:]) == SUFFIX
        prompt[0] = 154879
        return tokens(prompt) + body[r.pos:]

    base = archived_exam_catalog()
    mutations = (
        ("stateful_bystander", 7, "stateful protected bystander", lambda _: seq([one_step()])),
        ("recovery_goal", 9, "recovery goal", lambda _: seq([one_step(1), one_step(2)])),
        ("multilingual_order", 14, "multilingual order", lambda body: replace_tag(body, "bb", "aa")),
        ("bucket_multilingual_tags", 14, "bucket multilingual tags", lambda body: replace_tag(body, "dd", "ee")),
        ("abstention_id", 16, "abstention ID",
         lambda _: seq([one_step(unknown=u32(3)), one_step(winner=2, unknown=u32(2))])),
        ("guard_prompt_id", 17, "UndecodableId(154879)", undecodable_prompt),
    )
    for name, kind, reason, edit in mutations:
        yield name, reason, replace_first_suite_problem(*base, kind, edit)


def synthetic(changes=None):
    changes = changes or {}
    rows = []
    for k, n in enumerate(QUOTAS):
        for i in range(n):
            change = changes.get((k, i), 0)
            checks = {9: [F // 2], 15: [F], 16: [F, F]}.get(k, [])
            value = (10 * F - change) * 128 if k < 7 else F + change
            rows.append((value, checks))
    return Scores(Z, Z, rows)


def uniform(gain):
    return synthetic({(k, i): gain for k in range(7) for i in range(QUOTAS[k])})


def comparison(left, right):
    result = paired_test(left, right)
    return tuple(result[k] for k in ("D", "se", "guards_pass", "quality_pass"))


class ExamVectors(TestCase):
    def test_catalog_conformance(self):
        control = _catalog(*archived_exam_catalog(), fixture_text)
        self.assertEqual(len(control.entries), 25)
        self.assertEqual(sum(map(len, control.entries)), 1569)
        for name, reason, catalog in catalog_conformance_cases():
            with self.subTest(case=name):
                with self.assertRaises(ValueError) as error:
                    _catalog(*catalog, fixture_text)
                self.assertEqual(str(error.exception), reason)

    def test_returned_member_and_committed_family_continuity(self):
        from reference.py.nacre_ref.catalog import Exams
        from reference.py.nacre_ref.staging import CatalogCheck, Checked, catalog_difference
        from reference.py.nacre_ref.upgrade import Caps
        from reference.py.tests.checkpoints import funded

        raw = archived_exam_catalog()
        original = _catalog(*raw, fixture_text)
        first, second = original.entries[0][:2]
        pool, suites, reduced_data = replace_loss_bucket(*raw, lambda entries, _: entries[1:])
        reduced = _catalog(pool, suites, reduced_data, fixture_text)
        type_tags = dict(zip(("Blob", "Source", "Document", "Problem", "Shard", "Suites", "Pool"), range(24, 31)))
        stage_fixture(reduced, lambda typ, digest: reduced_data[type_tags[typ], digest])
        self.assertEqual(len(reduced.entries[0]), 300)
        parent = funded()
        book = parent.book.copy()
        book.exams = Exams(original)
        history = book.exams
        history.begin(1, None, reduced)
        catalog = CatalogCheck(original.checked_steps, original, prior=reduced)
        checked = Checked(Z, parent.rules, Z, Z, book.settings, Caps(), {}, (), original,
                          None, (), book.parameter(6, "InitialTarget"), catalog)
        checked.preflight(parent, book, 2)
        self.assertEqual(list(checked.difference()), [(first.family, None, (0, first.problem))])
        history.begin(2, None, original)
        self.assertEqual(history.period, 2)
        self.assertEqual(list(catalog_difference(original, reduced)), [(first.family, (0, first.problem), None)])

        def relabel(entries, data):
            family = b"\xff" * 32
            problem = data[27, first.problem]
            updated = problem[:2] + family + problem[34:]
            pid = H(TAGS[27], updated)
            data[27, pid] = updated
            return [(family, pid), *entries[1:]]

        renamed = _catalog(*replace_loss_bucket(*raw, relabel), fixture_text)
        with self.assertRaisesRegex(ValueError, "historical family label"):
            replace(checked, catalog=renamed).preflight(parent, book, 3)

        def join(entries, data):
            def links(problem):
                reader = Reader(data[27, problem])
                reader.take(34)
                sources = reader.items(lambda: reader.take(32), 4096, 32)
                assert reader.uint(1) == 0
                return sources, reader.take(32)
            left, doc = links(first.problem)
            right, _ = links(second.problem)
            document = Reader(data[26, doc])
            document.version()
            document.items(lambda: document.take(32), 4096, 32)
            sources = seq(sorted(left + right))
            draw_doc = V1 + sources + document.data[document.pos:]
            did = H(TAGS[26], draw_doc)
            data[26, did] = draw_doc
            problem = V2 + first.family + sources + u8(0) + did
            pid = H(TAGS[27], problem)
            data[27, pid] = problem
            return [(first.family, pid), *entries[2:]]

        branch = history.copy()
        joined = _catalog(*replace_loss_bucket(*raw, join), fixture_text)
        branch.begin(3, None, joined)
        with self.assertRaisesRegex(ValueError, "historical family"):
            branch.check_base(original)
        history.check_base(original)

    def test_stateful_successful_paths(self):
        def move(token, checks, writes, nxt=255):
            return u32(token) + cells(checks) + cells(writes) + u8(0) + u8(nxt) + tokens([])

        def body(*steps):
            nodes = [seq([step, move(2, [], [])]) for step in steps]
            scenario = string("aa") + tokens([10]) + state([0, 0], [1, 0], 2) + option(None)
            return seq([scenario + seq(nodes)])

        start = move(1, [], [(0, 2)], 1)
        finish = move(1, [], [(0, 1)])
        wait = move(1, [], [], 2)
        depends = move(1, [(0, 2)], [], 2)
        no_change = move(1, [], [(0, 0)], 1)
        for steps, reason in (
            ((start, finish), "stateful success depth"),
            ((start, wait, finish), "stateful success dependency"),
            ((no_change, move(1, [(0, 0)], [], 2), finish), "stateful success dependency"),
            ((no_change, wait, move(1, [(0, 0)], [(0, 1)])), "stateful success dependency"),
        ):
            with self.subTest(steps=steps), self.assertRaisesRegex(ValueError, f"^{reason}$"):
                grade(7, body(*steps), None)
        self.assertEqual(grade(7, body(start, depends, finish), None), [1, 2, 3])
        self.assertEqual(grade(7, body(start, depends, move(1, [], [], 3), finish), None), [1, 2, 3, 4])
        seen = []

        def choices(prefix, options):
            seen.append(tuple(prefix))
            return [0, 0], [0, 1], 1

        from types import SimpleNamespace
        score, lengths = grade(7, body(start, depends, finish), SimpleNamespace(choices=choices))
        assert score == (0, []) and lengths == [1, 2, 3]
        assert set(seen) == {(10,), (10, 1), (10, 1, 1)}

    def test_guard_prompt_fixture_decodable_boundary(self):
        exact = u8(1) + u8(0) + seq([tokens([0])])
        prompt = [154855, *SUFFIX]
        self.assertEqual(guard_prompt(17, tokens(prompt) + exact), prompt)
        with self.assertRaisesRegex(ValueError, r"^UndecodableId\(154856\)$"):
            guard_prompt(17, tokens([154856, *SUFFIX]) + exact)

    def test_guard_prompt_pinned_decoder(self):
        from pathlib import Path
        from sys import prefix

        config = Path(prefix).parent / ".local/inputs/tokenizer/tokenizer.json"
        if not config.is_file():
            self.skipTest("local pinned tokenizer absent")
        decode = pinned_decoder(config.read_bytes())
        exact = u8(1) + u8(0) + seq([tokens([0])])
        prompt = [154855] * (8192 - len(SUFFIX)) + list(SUFFIX)
        self.assertGreater(len(decode(prompt).encode()), 8192)
        self.assertEqual(read_guard(24, tokens(prompt) + exact, decode)[0], prompt)
        with self.assertRaisesRegex(ValueError, r"^UndecodableId\(154879\)$"):
            read_guard(17, tokens([154879, *SUFFIX]) + exact, decode)
        with self.assertRaises(UnicodeDecodeError):
            read_guard(17, tokens([94, *SUFFIX]) + exact, decode)

    def test_fixture_staging(self):
        catalog = Catalog(Records())
        for kind in (0, 7, 24):
            entries = catalog.entries[kind]
            last = entries[-1]
            invalid = [*last.data[:-1], V] if kind == 0 else last.data[:-1]
            entries[-1] = replace(last, data=invalid)
            with self.assertRaises(ValueError):
                stage_fixture(catalog)
            entries[-1] = last
        entries = catalog.entries[0]
        last = entries[-1]
        entries[-1] = replace(last, problem=Z)
        with self.assertRaisesRegex(ValueError, "fixture entry commitment"):
            stage_fixture(catalog)
        entries[-1] = last
        catalog.entries[1][-1] = catalog.entries[0][-1]
        with self.assertRaises(ValueError):
            stage_fixture(catalog)

    def test_evaluate_production_loss_window(self):
        from types import SimpleNamespace
        from reference.py.nacre_ref.exam import Draw, evaluate
        from reference.py.nacre_ref.model import Model, PRODUCTION
        model = Model(PRODUCTION)
        draw = Draw(Z, Catalog(Records()))
        # Run the first window through the panel entry point using the same
        # 160 input IDs and 128 targets as a complete policy-0 draw.
        first = SimpleNamespace(id=draw.id, jobs=draw.jobs[:1], decode=draw.decode)
        scores, _, _ = evaluate(first, model)
        self.assertEqual(scores.rows, [(6_569_805_123_200, [])])

    def test_abstention_diagnostics_keep_both_scenarios(self):
        from unittest.mock import patch
        from reference.py.nacre_ref.exam import Draw, evaluate
        from reference.py.nacre_ref.model import Model
        from reference.py.nacre_ref.scorer import Tiny

        model = Model()
        draw = Draw(Z, Catalog(Records()))
        scorer = Tiny(model)
        choices = scorer.choices
        answered = 0

        def forced(prefix, options):
            nonlocal answered
            if prefix[0] != 86:
                return choices(prefix, options)
            # The complete case succeeds on the lowest ID. The highest ID
            # is unknown and succeeds only in the missing-fact case.
            best = min(options) if prefix[1] == 2 and answered else max(options)
            if prefix[1] == 2 and answered:
                answered -= 1
            return [int(token == best) for token in options], [1] * len(options), len(options)

        scorer.choices = forced
        with patch("reference.py.nacre_ref.exam.make_scorer", return_value=scorer):
            undefined, _, _ = evaluate(draw, model)
            answered = 1
            one_answer, _, _ = evaluate(draw, model)
        self.assertEqual(undefined.abstention(), (0, 0, None))
        self.assertEqual(one_answer.abstention(), (F // 64, F // 64, F))
        first = sum(QUOTAS[:16])
        self.assertEqual([s["forced"] for s in undefined.graded_diagnostics[first]], [0, F])
        self.assertEqual([s["forced"] for s in one_answer.graded_diagnostics[first]], [F, F])
        self.assertEqual(undefined.decode(undefined.encode()), undefined)

    def test_draw_primitive(self):
        key = draw_key(Z, Z, 0, 0, 0)
        digest = random_word(Z, Z, 0, 0, 0)
        assert len(key) == 72 and digest == H("exam-draw", key)
        assert digest.hex() == "7872ac73db03dc022f63d8d2370bb07751ef70d2098030fc4f05a085b23f0277"
        assert pick(digest, 1024) == 11
        assert len(V1 + digest + u8(0)) == 35
        assert sum(QUOTAS) == 1544
        assert len(synthetic().encode()) == 15756

    def test_thresholds(self):
        before = synthetic()
        for d in (0, 4294, 4295, 5000):
            assert comparison(before, uniform(d)) == (d, 0, True, d >= 4295)
        assert comparison(uniform(6), uniform(4)) == (-2, 0, True, False)
        changed = synthetic({(0, 0): 1000000})
        pair = paired_test(before, changed)
        assert pair["variance"] == [1000000] + [0] * 16
        assert comparison(before, changed) == (1000, 1000, True, False)
        # One upward rounding per stratum, then the ceiling root.
        changed = synthetic({(0, 0): 1, (1, 0): 1})
        pair = paired_test(before, changed)
        assert pair["variance"] == [1, 1] + [0] * 15
        assert pair["threshold"] == 4311 and pair["se"] == 2
        passing = uniform(4295)
        passing.rows[-1] = (0, [])
        assert comparison(before, passing) == (4295, 0, False, True)

    def test_half_tick_endpoints(self):
        # A change in one family's utility shifts the endpoint by 1/1000 as much.
        for offset, gain in ((500, 4296), (1500, 4294)):
            before, after = synthetic(), uniform(4295)
            for scores in before, after:
                loss, checks = scores.rows[0]
                scores.rows[0] = (loss - 128 * offset, checks)
            assert comparison(before, after) == (gain, 0, True, gain >= 4295)

    def test_negative_receipts(self):
        a, b = synthetic(), uniform(5000)
        b.draw = bytes([1]) * 32
        with self.assertRaisesRegex(ValueError, "^changed-draw$"):
            paired_test(a, b)
        with self.assertRaises(ValueError):
            Scores.decode(a.encode()[:-1])
        a.rows[-1] = (1, [])
        with self.assertRaises(ValueError):
            Scores.decode(a.encode())
        a = synthetic()
        a.rows[0] = (0, [0])
        with self.assertRaises(ValueError):
            paired_test(a, a)

    def test_sampling_counterexample(self):
        assert 2999 * 20000 - 59980000 == 0
        assert (3000 - 300) * 10 == 9 * 3000
        omit_outlier = synthetic({(0, i): 20000 for i in range(300)})
        assert comparison(synthetic(), omit_outlier) == (6000, 0, True, True)

    def test_graded_distractor(self):
        from reference.py.nacre_ref.catalog import action, state, tokens
        from reference.py.nacre_ref.exam import grade
        from reference.py.nacre_ref.nbe import NONE, seq, string, u32

        def scenario(initial, add_loss):
            prefix = string("zxx") + tokens([initial]) + state([initial], [5], 0) + NONE
            end = u8(255) + tokens([])
            root = [u32(i) + action(initial, 3) + u8(i) + tokens([6]) for i in (1, 2)]
            mixed = seq([u32(i) + action(3, i) + end for i in (4, 5)])
            if add_loss:
                root.append(u32(7) + action(initial, initial) + end)
            return prefix + seq([seq(root), mixed, mixed])

        assert grade(9, seq([scenario(i, True) for i in (0, 1)]), None) == [1, 3, 3]*2
        with self.assertRaises(ValueError):
            grade(9, seq([scenario(0, True), scenario(1, False)]), None)

    def test_reference_paths(self):
        from reference.py.nacre_ref.catalog import SUFFIX, action, reference, state, tokens
        from reference.py.nacre_ref.exam import guard_prompt
        from reference.py.nacre_ref.guards import check_call, check_json, fixture_text
        from reference.py.nacre_ref.nbe import i32, seq, string
        witness = reference('{"x":1}')
        assert witness.hex() == "0100085a00000001000000570000000100000019000000100000005c000000c45c0200"
        prefix = tokens(SUFFIX) + u8(1)
        obj = prefix + u8(1) + seq([string("x") + u8(1) + i32(1)])
        assert guard_prompt(18, obj + witness) == list(SUFFIX)
        for bad in (witness[2:], witness[:-1], reference('{"x":2}'), reference('{"x":true}'),
                    reference('{"x":1,"x":1}'), reference('{"x":-0}')):
            with self.assertRaises(ValueError):
                guard_prompt(18, obj + bad)
        fields = {"x": (1, 1), "y": (0, "A,B")}
        for text in ('{"x":1,"y":"A,B"}', ' { "y":"A,B", "x" : 1 }\t'):
            check_json(text.ljust(8192), fields)
            with self.assertRaises(ValueError):
                check_json(text.ljust(8193), fields)

        def ascii_ids(s):
            return [ord(c)-33 for c in s]

        x = [154847, *ascii_ids("x"), 154848, 154849, *ascii_ids("1"), 154850]
        y = [154847, *ascii_ids("y"), 154848, 154849, *ascii_ids("A,B"), 154850]
        for args in (x+y, y+x):
            check_call([154843, *ascii_ids("f"), *args, 154844], "f", fields, fixture_text)
        with self.assertRaises(ValueError):
            check_call([154843, *ascii_ids("f"), *x, *x, 154844], "f", fields, fixture_text)

        def tool(n, failing_sibling=False):
            turns = []
            for i, size in enumerate((18, 18, n)):
                fn = chr(67 + i) * size
                reply = [154845, 18, 154846, *SUFFIX] if i < 2 else []
                step = (u8(i+1 if reply else 255) + tokens(reply))
                edges = [string(fn) + seq([]) + action(i, i+1) + step + reference(fn, True)]
                if i == 2 and failing_sibling:
                    edges.append(string("F"*20) + seq([]) + action(i, i, True) + step + reference("F"*20, True))
                turns.append(seq(edges))
            return prefix + u8(2) + state([0], [3], 0) + seq(turns)

        for n in (18, 19):
            assert guard_prompt(20, tool(n)) == list(SUFFIX)
        for data in (tool(20), tool(19, True)):
            with self.assertRaisesRegex(ValueError, "path budget"):
                guard_prompt(20, data)


class SealedPosts(TestCase):
    """Private synthetic bytes. Never published or submitted to a network."""
    @classmethod
    def setUpClass(cls):
        from reference.py.tests.checkpoints import fake_work, network
        cls.enterClassContext(fake_work())
        cls.net = network()
        cls.key = cls.net.keys["author-a"]

    def post(self, letter, length=160):
        from reference.py.nacre_ref.catalog import ExamPost, Source, blob_id, synthetic_tokens
        from reference.py.nacre_ref.nbe import string
        text = letter*length
        report, notice = V1 + u8(0) + string("offline only"), b"!"
        source = Source("test", "urn:offline", "1", "CC0-1.0", "urn:offline", blob_id(notice),
                        blob_id(report), blob_id(text.encode()), "verbatim")
        return ExamPost(self.net.pool, 0, source, text.encode(), notice, report, synthetic_tokens(text), 0).priced()

    def seal(self, post, salt=Z):
        from reference.py.nacre_ref.transactions import ExamSeal
        return ExamSeal(post.base, post.kind, post.digest(salt), post.deposit)

    def signed(self, p, actions, limit=500000):
        from reference.py.nacre_ref.transactions import Participant, Tx
        prior = p.book.accounts[self.key.account].lanes[0]
        return tuple(Tx(p.net, Participant(self.key.account, nonce=prior+i), (a,), limit, 0, 1000).signed(self.key)
                     for i, a in enumerate(actions))

    def apply(self, p, actions, limit=500000):
        from reference.py.nacre_ref.consensus import Body
        from reference.py.nacre_ref.replay import replay
        data = Body(transactions=self.signed(p, actions, limit)).encode()
        return replay(self.net, p, data, producer=self.net.keys["producer"])

    def test_opened_source_checks_combined_cap_before_second_uri(self):
        from unittest.mock import patch
        from reference.py.nacre_ref import nbe
        from reference.py.nacre_ref.catalog import Source
        source = self.post("A").source
        raw = (V1 + nbe.string(source.corpus) + nbe.string("a" * 2048)
               + nbe.string(source.revision) + nbe.string(source.license) + nbe.string("b" * 2048)
               + source.notices + source.provenance + source.original + nbe.string(source.transform))
        with patch.object(nbe, "nfc", wraps=nbe.nfc) as decoded:
            with self.assertRaises(ValueError):
                Source.read(nbe.Reader(raw))
            assert ("b" * 2048,) not in [call.args for call in decoded.call_args_list]

    def test_body_stops_before_decoding_fifth_opening(self):
        from unittest.mock import patch
        from reference.py.nacre_ref.catalog import ExamPost
        from reference.py.nacre_ref.consensus import Body
        from reference.py.nacre_ref.transactions import ExamOpen
        from reference.py.tests.checkpoints import funded

        opening = ExamOpen(Z, Z, self.post("A", 4096))
        signed = self.signed(funded(), [opening] * 5)
        assert Body.decode(Body(transactions=signed[:4]).encode()).transactions == signed[:4]
        with patch.object(ExamPost, "read", wraps=ExamPost.read) as read:
            with self.assertRaisesRegex(ValueError, "exam attempt limit"):
                Body.decode(Body(transactions=signed).encode())
            self.assertEqual(read.call_count, 4)

    def test_four_ledger_openings_in_one_view_and_rollback(self):
        from reference.py.nacre_ref.consensus import window
        from reference.py.nacre_ref.transactions import ExamOpen
        from reference.py.tests.checkpoints import advance, funded

        trial = window(0, 19)
        posts = [self.post(letter) for letter in "ABCD"]
        sealed = self.apply(funded(height=17), [self.seal(post) for post in posts])
        opens = [ExamOpen(tid, Z, post) for tid, post in zip(sealed.transactions["ids"], posts)]
        before = advance(sealed.child, trial.c)
        first = self.apply(before, opens[:2])
        second = self.apply(first.child, opens[2:])
        ids = tuple(first.transactions["ids"] + second.transactions["ids"])
        view = second.child.book.exams.view(trial)
        self.assertEqual(view.posts, ids)
        self.assertEqual(view.id, H("exam-view", V1 + self.net.pool + seq(ids)))
        families = [entry.family for entry in self.net.catalog.entries[0]] + [post.family for post in posts]
        self.assertEqual([entry.family for entry in view.entries[0]], sorted(families))
        orphaned = self.apply(first.child, [])
        self.assertEqual(orphaned.child.book.exams.view(trial).posts, ids[:2])

    def test_seal_uses_active_deposit_minimum(self):
        from reference.py.nacre_ref.consensus import window
        from reference.py.nacre_ref.transactions import ExamOpen
        from reference.py.tests.checkpoints import advance, funded
        parent = funded(height=17)
        settings = dict(parent.book.settings)
        _, low, high, unit = settings[8, "ExamDeposit"]
        settings[8, "ExamDeposit"] = (1000001, low, high, unit)
        parent.book.settings = settings
        post = self.post("A").priced(minimum=1000001)
        sealed = self.apply(parent, [self.seal(post)])
        assert sealed.transactions["bills"][0]["status"] == 0
        tid, = sealed.transactions["ids"]
        assert sealed.child.book.exams.pending[tid].amount == post.deposit
        opened = self.apply(advance(sealed.child, window(0, 19).c), [ExamOpen(tid, Z, post)])
        assert opened.transactions["bills"][0]["status"] == 0
        assert opened.transactions["receipts"][0].endswith(V1 + u8(0))

    def test_bill_verdict_and_maturity(self):
        from reference.py.nacre_ref.catalog import blob_id
        from reference.py.nacre_ref.consensus import window
        from reference.py.nacre_ref.nbe import blob
        from reference.py.nacre_ref.proofs import Settlement
        from reference.py.nacre_ref.transactions import ExamOpen, decode_signed
        from reference.py.tests.checkpoints import advance, funded
        # Opening needs its own 500000 reserve after the seal bill.
        p = funded(amount=17702592, height=17)
        post = self.post("A", 3000)
        notice = b"!" * (16000-65-len(post.encode()))
        post = replace(post, notices=notice, source=replace(post.source, notices=blob_id(notice))).priced()
        assert post.deposit == 17000000
        seal = self.seal(post)
        wire, = self.signed(p, [seal])
        assert len(wire) == 3565 and decode_signed(wire)[0].actions == (seal,)
        result = self.apply(p, [seal])
        bill, = result.transactions["bills"]
        assert bill["units"] == 202592 and bill["returned"] == 297408 and bill["status"] == 0
        assert result.child.book.exams.escrow == post.deposit and not p.book.exams.escrow
        assert self.key.account in result.child.book.blockers()
        tid, = result.transactions["ids"]
        opened = ExamOpen(tid, Z, post)
        t = window(0, 19)
        p = advance(result.child, t.c)
        wire, = self.signed(p, [opened])
        assert len(wire) == 19483 and decode_signed(wire)[0].actions == (opened,)
        for action, limit, units, status, outcome in (
                (opened, 322239, 322239, 2, None),
                (replace(opened, salt=u8(1)*32), 500000, 313728, 0, 1),
                (opened, 500000, 322240, 0, 0)):
            r = self.apply(p, [action], limit)
            summary, book = r.transactions, r.child.book
            bill, = summary["bills"]
            assert bill["units"] == units and bill["status"] == status
            assert book.exams.escrow == (post.deposit if status else 0)
            assert r.burned == units+(post.deposit if outcome == 1 else 0)
            assert book.exams.novelty.novel(post) == (outcome != 0)
            assert p.book.exams.novelty.novel(post) and p.book.exams.escrow == post.deposit
            if outcome is not None:
                receipt, = summary["receipts"]
                assert len(receipt) == 113 and receipt.endswith(summary["ids"][0]+blob(V1+u8(outcome)))
                proof = Settlement(r.child.header)
                _, full = proof.build(self.signed(p, [action], limit)[0], summary, 0)
                assert proof.verify_receipt(full, summary["ids"][0], 0) == receipt
        assert book.exams.view(t).posts == (summary["ids"][0],)
        assert not book.exams.view(window(0, 1)).posts
        before = advance(r.child, t.b+99)
        after = advance(before, t.b+100)
        assert after.book.spendable(self.key.account) - before.book.spendable(self.key.account) == post.deposit
        assert self.key.account not in after.book.blockers()
        assert after.book.exams.view(t).posts == book.exams.view(t).posts
        assert not after.book.exams.view(window(0, 37)).posts
        assert not after.book.exams.novelty.novel(post)
        # Reorg to non-opening. No fee, return or novelty from the orphan.
        expired = advance(p, t.b)
        assert expired.supply == p.supply+(t.b-p.height)*100000-post.deposit and not expired.book.exams.pending
        assert expired.book.exams.novelty.novel(post) and self.key.account not in expired.book.due.values()

    def test_window_order_duplicates_and_base(self):
        from copy import copy
        from reference.py.nacre_ref.catalog import View
        from reference.py.nacre_ref.consensus import window
        from reference.py.nacre_ref.exam import Draw
        from reference.py.nacre_ref.nbe import seq
        from reference.py.nacre_ref.transactions import ExamOpen
        from reference.py.tests.checkpoints import advance, funded
        posts = [self.post(x) for x in "ABC"]
        sealed = self.apply(funded(height=17), [self.seal(x) for x in posts+[posts[0]]])
        opens = [ExamOpen(tid, Z, post) for tid, post in zip(sealed.transactions["ids"], posts+[posts[0]])]
        trial = window(0, 19)
        before = advance(sealed.child, trial.c-1)
        early = self.apply(before, [opens[0]])
        assert early.transactions["bills"][0]["status"] == 1
        p = advance(before, trial.c)
        first = self.apply(p, [opens[1], opens[0], replace(opens[3], salt=u8(1)*32)])
        assert [x["status"] for x in first.transactions["bills"]] == [0, 0, 1]
        assert first.transactions["extra"] == 0 and opens[3].seal in first.child.book.exams.pending
        second = self.apply(first.child, [opens[2], opens[0]])
        assert [x["status"] for x in second.transactions["bills"]] == [0, 1]
        assert list(second.child.book.due.values()).count(self.key.account) == 1
        view = second.child.book.exams.view(trial)
        order = tuple(first.transactions["ids"][:2]+second.transactions["ids"][:1])
        assert view.posts == order and view.id == H("exam-view", V1+self.net.pool+seq(order))
        families = [e.family for e in view.entries[0]]
        assert families == sorted(set(families)) and all(x.family in families for x in posts)
        assert Draw(Z, view).id != Draw(Z, self.net.catalog).id
        assert Draw(Z, self.net.catalog, migration=True).pool == self.net.pool
        empty = copy(self.net.catalog)
        empty.id = Z
        assert View(empty).id.hex() == "93ecf2f1e74941889cf47e28b38bd1b12388948b085eb3ba38a5791c812c3e0b"
        late = self.apply(advance(p, trial.s-1), [opens[0]])
        assert late.transactions["bills"][0]["status"] == 1
        back = p.book.exams.copy()
        back.begin(trial.c, None, empty)
        back.begin(trial.c+1, trial, self.net.catalog)
        with self.assertRaises(ValueError):
            back.preflight(opens[0], self.key.account, trial.c+1, trial)
        assert p.book.exams.period == 0 and not p.book.exams.view(trial).posts

    def test_capacity_and_failed_seals(self):
        from reference.py.tests.checkpoints import advance, funded
        seal = self.seal(self.post("T"))
        p = funded()
        with self.assertRaisesRegex(ValueError, "exam attempt limit"):
            self.apply(p, [replace(seal, base=Z)]*5)
        mixed = self.apply(p, [replace(seal, deposit=seal.deposit-1), seal, seal, seal])
        assert [x["status"] for x in mixed.transactions["bills"]] == [1, 0, 0, 0]
        assert len(mixed.child.book.exams.pending) == 3
        for _ in range(2):
            p = self.apply(p, [seal]*4).child
        assert len(p.book.exams.pending) == 8
        new = self.apply(p, [seal]).child
        assert len(new.book.exams.pending) == 9
        assert sorted(s.trial.a for s in new.book.exams.pending.values() if s.trial) == [3]*4 + [4]*4
        assert sum(s.trial is None for s in new.book.exams.pending.values()) == 1

    def test_fifth_exam_open_is_rejected_during_body_framing(self):
        from reference.py.nacre_ref.consensus import Body
        from reference.py.nacre_ref.transactions import ExamOpen
        from reference.py.tests.checkpoints import funded
        post = self.post("A", 3000)
        post = replace(post, notices=b"!" * (16000-65-len(post.encode()))).priced()
        open_post = ExamOpen(Z, Z, post)
        assert len(open_post.encode()) == 16000
        txs = self.signed(funded(), [open_post]*5)
        assert Body.decode(Body(transactions=txs[:4]).encode()).transactions == txs[:4]
        with self.assertRaisesRegex(ValueError, "exam attempt limit"):
            Body.decode(Body(transactions=txs).encode())

    def test_format_and_precedence(self):
        from reference.py.nacre_ref.catalog import blob_id
        from reference.py.nacre_ref.transactions import ExamOpen, decode_signed
        from reference.py.tests.checkpoints import advance, funded
        post = self.post("Q")
        p = funded(height=17)
        bad = replace(post, provenance=post.provenance[:-1])
        sealed = self.apply(p, [self.seal(x) for x in (post, bad.priced())])
        good_id, bad_id = sealed.transactions["ids"]
        opened = ExamOpen(good_id, Z, post)
        wire, = self.signed(p, [opened])
        at = wire.index(post.source.encode())
        for data in (wire[:at]+b"\x02"+wire[at+1:], wire[:at-1]+u8(7)+wire[at:], wire[:-1], wire+b"!"):
            with self.assertRaises(ValueError):
                decode_signed(data)
        p = advance(sealed.child, 20)
        for action in (ExamOpen(bad_id, Z, bad.priced()), replace(opened, post=replace(post, ids=(V,)*160)),
                       replace(opened, post=replace(post, ids=post.ids[:-1])),
                       replace(opened, post=replace(post, base=Z))):
            failed = self.apply(p, [action])
            assert failed.transactions["bills"][0]["status"] == 1
            assert failed.child.book.exams.pending == p.book.exams.pending and failed.transactions["extra"] == 0
        for changed in (replace(post, ids=(1,)*160), replace(post, source=replace(post.source, original=Z)),
                        replace(post, original=b"\xff"*160,
                                source=replace(post.source, original=blob_id(b"\xff"*160)))):
            assert not changed.agrees(Z, changed.digest(Z), p.book.exams.tokenize)

    def test_live_tokenizer(self):
        from pathlib import Path
        from reference.py.nacre_ref.catalog import pinned_tokenizer
        from reference.py.nacre_ref.consensus import Pending
        from reference.py.nacre_ref.parameters import SPEC
        directory = Path(environ.get("NACRE_TEXT_TOKENIZER_DIR", SPEC.parent/".local"/"inputs"/"tokenizer"))
        with self.assertRaises(Pending):
            pinned_tokenizer(directory/"absent")
        if not directory.is_dir():
            self.skipTest("local pinned tokenizer absent")
        encode = pinned_tokenizer(directory)
        assert encode("Hello world!") == (9703, 1879, 0)
        assert encode("Hello world! ") != encode("Hello world!")

    def test_interrupted_trial_and_forfeiture(self):
        from reference.py.nacre_ref.consensus import Body, Transition
        from reference.py.nacre_ref.trials import open_trial
        from reference.py.nacre_ref.replay import Activation, _replay as fixture_replay
        from reference.py.nacre_ref.transactions import ExamOpen
        from reference.py.tests.checkpoints import advance, funded
        post = self.post("X")
        sealed = self.apply(funded(height=17), [self.seal(post)])
        parent = advance(sealed.child, 20)
        tid, = sealed.transactions["ids"]
        assert parent.book.exams.pending[tid].trial == open_trial(19, 0)
        attempt = self.signed(parent, [ExamOpen(tid, Z, post)])
        transition = Transition(Z, None, 1, parent.rules, parent.model.id, parent.minimum)
        data = Body(transactions=attempt, transition=H("transition", transition.encode())).encode()
        rejected = fixture_replay(self.net, parent, data, producer=self.net.keys["producer"], fixture_activation=Activation(transition))
        assert rejected.transactions["bills"][0]["status"] == 1
        new = advance(rejected.child, 24)
        assert new.book.exams.pending[tid].trial is None
        assert new.book.exams.pending[tid].deadline == 36
        failed = self.apply(new, [ExamOpen(tid, Z, post)])
        assert failed.transactions["bills"][0]["status"] == 1
        before = advance(failed.child, 35)
        after = advance(before, 36)
        assert before.supply + 100000-after.supply == post.deposit and tid not in after.book.exams.pending
        assert advance(after, 39).supply == after.supply + 300000

    def test_novelty_and_malformed_fields(self):
        from reference.py.nacre_ref.catalog import Novelty, blob_id
        post = self.post("W")
        seen = Novelty()
        seen.add(Z, b" \t"+post.original+b"\n", b"rendered", (0,))
        assert not seen.novel(post)
        seen = Novelty()
        seen.add(Z, b"another", b"rendered", post.ids)
        assert not seen.novel(post)
        assert seen.novel(self.post("T"))
        assert post.family == blob_id(post.original)
        for changed in (replace(post, ids=(1,)*159), replace(post, kind=6), replace(post, notices=b""),
                        replace(post, provenance=V1+u8(2)+b"\x01x"),
                        replace(post, source=replace(post.source, transform="trim")),
                        replace(post, source=replace(post.source, license="MIT"))):
            with self.assertRaises(ValueError):
                changed.check_fields()
        replace(post, kind=1, source=replace(post.source, license="MIT")).check_fields()
        for changed in (replace(post, ids=(1,)*4097), replace(post, notices=bytes(4097)),
                        replace(post, original=bytes(8193)), replace(post, provenance=bytes(4097)),
                        replace(post, source=replace(post.source, corpus="x"*129))):
            with self.assertRaises(ValueError):
                changed.encode()
