"""05 generated outputs, including turns the current genesis does not draw."""
from hashlib import sha256
from os import environ
from pathlib import Path
from shutil import copytree
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase

from reference.py.nacre_ref.catalog import SUFFIX, action, guard, reference, state, tokens
from reference.py.nacre_ref.exam import check_history, generated_ids, generation, random_word
from reference.py.nacre_ref.guards import fixture_text, pinned_decoder
from reference.py.nacre_ref.model import Model, PRODUCTION
from reference.py.nacre_ref.nbe import H, V1, Z, i32, seq, string, u8
from reference.py.nacre_ref.parameters import SPEC
from reference.py.nacre_ref.scorer import F, Production, Tiny


class Script:
    def __init__(self, *steps):
        self.steps = iter(steps)
        self.calls = []

    def generate(self, history, limit, seed):
        self.calls.append((history, limit, seed))
        ids = next(self.steps)
        return ids, int(ids[-1] not in (154820, 154827, 154829))


def symbols(text):
    return [ord(c)-33 for c in text]


class Generation(TestCase):
    draw = SimpleNamespace(seed=Z, pool=Z)

    @classmethod
    def public_decoder(cls):
        if not hasattr(cls, "_public_decoder"):
            path = Path(environ.get("NACRE_TEXT_TOKENIZER_DIR", ".local/inputs/tokenizer")) / "tokenizer.json"
            if not path.is_file():
                from unittest import SkipTest
                raise SkipTest("local pinned tokenizer absent")
            cls._public_decoder = staticmethod(pinned_decoder(path.read_bytes()))
        return cls._public_decoder

    def test_public_tool_content_piece(self):
        decode = self.public_decoder()
        piece = [154843, 69, 154847, 87, 154848, 154849, 154851, 154850, 154844, 154829]
        split = piece[:6] + symbols("/nothink") + piece[7:]
        args = seq([string("x") + u8(0) + string("/nothink")])
        for witness, output in ((split, piece), (piece, split)):
            edge = string("f") + args + action(0, 1) + u8(255) + tokens([]) + V1 + tokens(witness)
            data = tokens(SUFFIX) + u8(1) + u8(2) + state([0], [1], 0) + seq([seq([edge])])
            assert generation(self.draw, 19, 0, data, Script(output), decode)[0] == (F, [])
            draw = SimpleNamespace(seed=Z, pool=Z, jobs=[(19, 0, data)], decode=decode)
            check_history(draw, 0, tuple(output), (F, []))

    def test_tool_reply_checked_before_following_path(self):
        good = [154845, 18, 154846, *SUFFIX]
        data = guard(20, bytes(32))
        assert tokens(good) in data
        malformed = ([154845, 154879, 154846, *SUFFIX],
                     [154845, 18, 154846, 154841, *SUFFIX])
        for reply in malformed:
            with self.subTest(reply=reply), self.assertRaises(ValueError):
                generation(self.draw, 20, 0, data.replace(tokens(good), tokens(reply), 1),
                           Script(), self.public_decoder())
        def edge(name, old, new, nxt, reply):
            return string(name) + seq([]) + action(old, new) + u8(nxt) + tokens(reply) + reference(name, True)

        calls = [
            [edge("C", 0, 1, 1, good), edge("Z", 0, 4, 3, malformed[0])],
            [edge("D", 1, 2, 2, good)],
            [edge("E", 2, 3, 255, [])],
            [edge("L", 4, 5, 255, [])],
        ]
        losing = tokens(SUFFIX) + u8(1) + u8(2) + state([0], [3], 0) + seq(map(seq, calls))
        with self.assertRaisesRegex(ValueError, "UndecodableId"):
            generation(self.draw, 20, 0, losing, Script(), self.public_decoder())

    def test_public_output_decodes_with_turn_budget(self):
        decode = self.public_decoder()
        budgets = []

        def tracked(ids, *bounds):
            budgets.append(bounds[0] if bounds else 1 << 24)
            return decode(ids, *bounds)

        answer = [112972] * 16
        data = tokens(SUFFIX) + u8(1) + u8(0) + seq([tokens(answer)])
        assert generation(self.draw, 21, 0, data, Script(answer + [154820]), tracked)[0] == (F, [])
        assert generation(self.draw, 21, 0, data, Script(answer + [220, 154820]), tracked)[0] == (0, [])
        assert budgets == [1 << 24, 8192, 8192] * 2

    def test_three_tool_turns_consume_each_causal_position_once(self):
        body = guard(20, bytes(32))
        data = tokens(SUFFIX) + body[len(tokens([2] * 29 + list(SUFFIX))):]
        calls = [[154843, 34 + i, 154844, 154829] for i in range(3)]
        replies = [[154845, 18 + i, 154846, *SUFFIX] for i in range(2)]
        history = [*SUFFIX, *calls[0], *replies[0], *calls[1], *replies[1], *calls[2][:-1]]
        expected = [(offset + i, i, token) for offset, call in zip((2, 12, 22), calls)
                    for i, token in enumerate(call)]

        for scorer in (Tiny(Model()), Production(Model(PRODUCTION))):
            with self.subTest(scorer=type(scorer).__name__):
                consumed, sampled = [], []

                def step(token):
                    consumed.append(token)
                    position = len(consumed) - 1

                    def choose(seed, index):
                        token = calls[len(sampled) // 4][index]
                        sampled.append((position, index, token))
                        return token

                    return SimpleNamespace(choose=choose)

                if isinstance(scorer, Tiny):
                    scorer.causal = True
                    scorer.forward = lambda token, cache: step(token)
                    scorer.dist = lambda token, cache=None: step(token)
                else:
                    scorer.session = lambda: SimpleNamespace(step=step)
                assert generation(self.draw, 20, 1, data, scorer)[0] == (F, [])
                assert consumed == history
                assert sampled == expected

    def test_exact(self):
        for kind in (17, 21, 22, 23, 24):
            data = guard(kind, bytes(8192))
            answer = [2, 2] if kind == 24 else [16, 16]
            for stop in (154820, 154827):
                row, result = generation(self.draw, kind, 0, data, Script(answer+[stop]))
                assert row == (F, []) and result["seed"] is None
                draw = SimpleNamespace(seed=Z, pool=Z, jobs=[(kind, 0, data)], decode=fixture_text)
                check_history(draw, 0, generated_ids(result), row)
            for ids, why in (([154820], "early-stop"), (answer+[154829], "wrong-stop"),
                             ([1]*64, "missing-stop"), ([154879, 154827], "format"),
                             ([1, 154820], "content")):
                row, result = generation(self.draw, kind, 1, data, Script(ids))
                assert row == (0, []) and result["failure"] == why
                assert result["generation"] == tokens(ids)+u8(why == "missing-stop")
        data = guard(17, bytes(32))
        assert generation(self.draw, 17, 1, data, Script([3, 5, 6, 5, 6, 5, 6, 154820]))[1]["failure"] == "repetition"
        answer = [4]*63
        data = tokens(SUFFIX)+u8(63)+u8(0)+seq([tokens(answer)])
        assert generation(self.draw, 21, 0, data, Script(answer+[154820]))[0] == (F, [])

    def test_repetition_at_nonzero_offset_distinguishes_periods_16_and_17(self):
        body = tokens(SUFFIX) + u8(1) + u8(0)
        period16 = [30] + list(range(16)) * 3
        period17 = [30] + list(range(17)) * 3
        exact = body + seq([tokens(period17)])
        assert generation(self.draw, 17, 0, exact, Script(period17 + [154820]))[0] == (F, [])
        assert generation(self.draw, 17, 0, exact, Script(period16 + [154820]))[1]["failure"] == "repetition"
        with self.assertRaisesRegex(ValueError, "guard loop"):
            generation(self.draw, 17, 0, body + seq([tokens(period16)]), Script())

    def test_json(self):
        data = guard(18, bytes(32))
        for text in ('{"x":0}', '{"x":false}', '{"x":0,"x":0}', '{"x":-0}', '{"x":0.0}', '{"x":1}'):
            row, trace = generation(self.draw, 18, 1, data, Script(symbols(text)+[154827]))
            assert row == (F if text == '{"x":0}' else 0, [])
            if text == '{"x":1}':
                assert trace["failure"] == "content"
        ids = [197, 201, *symbols('{"x":'), 220, *symbols('0}'), 198, 154827]
        assert generation(self.draw, 18, 1, data, Script(ids))[0] == (0, [])
        # A different valid tokenization and whitespace can represent the same typed result.
        decode = lambda ids, budget=None: ' { "x" : 0 } ' if ids == [100] else ''.join(chr(i+33) for i in ids)
        assert generation(self.draw, 18, 1, data, Script([100, 154820]), decode)[0] == (F, [])

    def test_public_json_whitespace(self):
        data = guard(18, bytes(32))
        ids = [197, 201, *symbols('{"x":'), 220, *symbols('0}'), 198, 154827]
        assert generation(self.draw, 18, 1, data, Script(ids), self.public_decoder())[0] == (F, [])

    def test_tools(self):
        data = guard(20, bytes(32))
        calls = [[154843, 34+i, 154844, 154829] for i in range(3)]
        scorer = Script(*calls)
        row, result = generation(self.draw, 20, 1, data, scorer)
        assert row == (F, []) and len(result["continuations"]) == 2
        draw = SimpleNamespace(seed=Z, pool=Z, jobs=[(20, 1, data)], decode=fixture_text)
        history_ids = generated_ids(result)
        assert history_ids == tuple(token for turn in calls for token in turn)
        check_history(draw, 0, history_ids, row)
        with self.assertRaisesRegex(ValueError, "extra generated IDs"):
            check_history(draw, 0, history_ids + (0,), row)
        base = random_word(Z, Z, 2, 20, 1)
        history = [2]*29+list(SUFFIX)
        for t, actual in enumerate(scorer.calls):
            assert actual == (history, 64-4*t, H("guard-sample", V1+base+u8(t)))
            history += calls[t]+[154845, 18+t, 154846, *SUFFIX]
        for extra in ([154841], [154828], [154843], [154845], [154847, 1, 154848]):
            malformed = [154843, 34, *extra, 154844, 154829]
            assert generation(self.draw, 20, 1, data, Script(malformed))[0] == (0, [])
        assert generation(self.draw, 20, 1, data, Script(calls[0], calls[2]))[0] == (0, [])
        # A listed failing edge is legal rule data and scores zero.
        edges = [string(fn)+seq([])+action(0, 1, bad)+u8(255)+tokens([])+reference(fn, True)
                 for fn, bad in (("C", True), ("D", False))]
        task = tokens(SUFFIX)+u8(1)+u8(2)+state([0], [1], 0)+seq([seq(edges)])
        assert generation(self.draw, 19, 0, task, Script(calls[0]))[1]["failure"] == "action"
        assert generation(self.draw, 19, 0, task, Script(calls[1]))[0] == (F, [])
        with self.assertRaises(ValueError):
            generation(self.draw, 19, 0, task[:-1], Script(calls[1]))

    def test_typed_call(self):
        args = seq([string("n")+u8(1)+i32(-5), string("ok")+u8(2)+u8(1)])
        def call(*pairs):
            ids = [154843, *symbols("fn")]
            for name, value in pairs:
                ids += [154847, *symbols(name), 154848, 154849, *symbols(value), 154850]
            return ids + [154844, 154829]
        first, second = ("n", "-5"), ("ok", "true")
        edge = (string("fn")+args+action(0, 1)+u8(255)+tokens([])
                + V1+tokens(call(first, second)))
        data = tokens(SUFFIX)+u8(1)+u8(2)+state([0], [1], 0)+seq([seq([edge])])
        for last, check in ((first, "action"), (("n", "-05"), "schema"), (second, "syntax"),
                            (("n", "5"), "arguments"), (("extra", "true"), "schema")):
            row, trace = generation(self.draw, 19, 0, data, Script(call(second, last)))
            assert row == (F if first == last else 0, [])
            assert trace["checks"][check] == (first == last)

    def test_last_stop(self):
        calls, turns = [], []
        for i, size in enumerate((18, 18, 19)):
            fn = chr(67+i)*size
            calls.append([154843, *symbols(fn), 154844, 154829])
            reply = [154845, 18, 154846, *SUFFIX] if i < 2 else []
            turns.append(seq([string(fn)+seq([])+action(i, i+1)+u8(i+1 if reply else 255)
                              +tokens(reply)+reference(fn, True)]))
        data = tokens(SUFFIX)+u8(1)+u8(2)+state([0], [3], 0)+seq(turns)
        assert sum(map(len, calls)) == 64
        assert generation(self.draw, 20, 1, data, Script(*calls))[0] == (F, [])
        # A longer alternative tokenization can exhaust the cap on a nonterminal.
        def decode(ids, budget=None):
            return "C"*18 if ids == [77]*61 else "".join(chr(i+33) for i in ids)
        scorer = Script([154843]+[77]*61+[154844, 154829])
        assert generation(self.draw, 20, 0, data, scorer, decode)[1]["failure"] == "exhausted"
        assert len(scorer.calls) == 1

    def test_independent_trace_builder_and_source_pin(self):
        # The independent builder verifies full bytes using a disposable
        # test engine. Changing the pinned source must fail before mining.
        runner = """
from hashlib import sha256
import runpy
import sys
from nacre_ref import randomx

class FixtureVm:
    def __init__(self, key):
        self.key = key

    def hash(self, header):
        return sha256(b'nacre-test-work' + self.key + header).digest()

    def close(self):
        pass

randomx.LightVm = FixtureVm
sys.argv.pop(0)
runpy.run_path(sys.argv[0], run_name='__main__')
"""
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec = copytree(SPEC, root/"spec")
            scripts = copytree(Path(__file__).resolve().parents[1], root/"reference"/"py")
            document = spec/"README.md"
            original = document.read_bytes()
            out = root/"traces"

            def run(name, *, check=True):
                return subprocess.run([sys.executable, "-B", "-c", runner, scripts/name, "--output-dir", out],
                                      cwd=scripts, check=check, capture_output=True)

            run("make_traces.py")
            names = ("00-genesis.json", "01.json", "02.json", "01-retry.json")
            sums = [f"{sha256((out/path).read_bytes()).hexdigest()}  {path}\n" for path in names]
            assert (out/"SHA256SUMS").read_text() == "".join(sums)
            run("check_traces.py")
            document.write_bytes(original+b"\nChanged source revision.\n")
            failed = run("make_traces.py", check=False)
            assert failed.returncode and b"genesis source revision" in failed.stderr
