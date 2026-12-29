"""Coverage at landing: pages, landing tails, clearing and the roster and coverage records.

The shared vector crates/nacre-order/tests/fixtures/coverage-landing.json is rebuilt here from the
reference coverage functions and the reference ledger and compared byte for byte. The Rust landing
tests replay the same blocks through the order coverage step and the settlement journal.

    python -B -m reference.py.tests.test_safety_coverage --write    rewrite the vector
"""
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase

from reference.py.nacre_ref import capacity, parameters, rewards
from reference.py.nacre_ref.catalog import tokens
from reference.py.nacre_ref.history import RosterStatus
from reference.py.nacre_ref.ledger import Clearing, Ledger, root, state_key
from reference.py.nacre_ref.model import TINY
from reference.py.nacre_ref.nbe import H, Reader, V1, Z, blob, option, u8, u64
from reference.py.nacre_ref.proofs import _snapshot_leaves
from reference.py.nacre_ref.records import safety_test_id
from reference.py.nacre_ref.replay import check_coverage, coverage_key, merge_coverage

VECTOR = Path(__file__).resolve().parents[3] / "crates/nacre-order/tests/fixtures/coverage-landing.json"
TOKENIZER, SCORER = b"\x11" * 32, b"\x22" * 32
P, X, Y, Z_MODEL = (bytes([n]) * 32 for n in (0x01, 0x0a, 0x0b, 0x0c))
AUTHOR = b"\xa0" * 32
FILING = b"\x33" * 32
PROOF = b"\x01"
POSITIONS = 2
QUALITY = 20000
SPACES = (32, 33, 34, 35, 37)
SETTINGS = parameters.decode(parameters.founding_table(money=parameters.FOUNDING_MONEY), founding=True)
TERMS = rewards.Terms.from_settings(SETTINGS, finality=SETTINGS[6, "Finality"][0])
WORK = capacity.layout_work(TINY)
LOAD, JOB = WORK.cold, capacity.behavior_price(WORK)


def test_wire(i):
    """A synthetic class 1 staged Greedy test tuple with prompt [154822, i]."""
    return (V1 + V1 + TOKENIZER + SCORER + u8(1) + u8(1) + tokens((154822, i))
            + blob(b"\x00", 4096) + option(None))


def commit(n):
    return bytes([0xc0 + n]) * 32


def arrival(i, filed, unsafe=False):
    return dict(test=i, filed=filed, unsafe=unsafe)


def block(name, height, parent=None, *, arrivals=(), page=None, children=(), unsafe=(), invalid=None):
    """children: (before, after, commit) in listed order; unsafe: (model, ordinal) pairs with U=1."""
    return dict(name=name, height=height, parent=parent, arrivals=list(arrivals), page=page,
                children=[dict(before=b, after=a, commit=c) for b, a, c in children],
                unsafe=[[m, i] for m, i in unsafe], invalid=invalid)


CASES = [
    dict(name="eleven tests with pages and the landing tail",
         roster=[arrival(i, 100 + i) for i in range(11)], start=199,
         blocks=[
             block("page from 0", 200, page=dict(model=X, start=0)),
             block("page from 4", 201, 0, page=dict(model=X, start=4)),
             block("the landing checks 8..10", 202, 1, children=[(P, X, commit(1))]),
             block("a filing before the landing adds 11", 202, 1, arrivals=[arrival(11, 202)],
                   children=[(P, X, commit(1))]),
             block("a filing alone", 202, 1, arrivals=[arrival(11, 202)]),
             block("a thirteenth test leaves five and a same-height page cannot help", 203, 4,
                   arrivals=[arrival(12, 203)], page=dict(model=X, start=8), children=[(P, X, commit(2))],
                   invalid="shortfall"),
             block("a page and a landing together store 12 once", 203, 4, page=dict(model=X, start=8),
                   children=[(P, X, commit(2))]),
             block("another model starts at zero", 203, 4, children=[(P, Y, commit(2))], invalid="shortfall"),
             block("a page not at k", 202, 1, page=dict(model=X, start=4), invalid="schedule"),
             block("one unsafe page test", 202, 1, page=dict(model=X, start=8), unsafe=[(X, 9)],
                   invalid="unsafe page"),
             block("a later child on another endpoint needs its own prefix", 202, 1,
                   children=[(P, X, commit(1)), (X, Y, commit(2))], invalid="shortfall"),
         ]),
    dict(name="four-test tail", roster=[arrival(i, 100 + i) for i in range(4)], start=199,
         blocks=[
             block("four tests land", 200, children=[(P, X, commit(1))]),
             block("four tests forbid a page", 200, page=dict(model=X, start=0), invalid="schedule"),
             block("both children of a four-test roster check every test", 200,
                   children=[(P, X, commit(1)), (X, Y, commit(2))]),
         ]),
    dict(name="five tests need a page", roster=[arrival(i, 100 + i) for i in range(5)], start=199,
         blocks=[
             block("a page from 0", 200, page=dict(model=X, start=0)),
             block("no immediate landing", 200, children=[(P, X, commit(1))], invalid="shortfall"),
             block("after the page the landing checks 4", 201, 0, children=[(P, X, commit(1))]),
         ]),
    dict(name="a new trigger during repair",
         roster=[arrival(i, 100 + i) for i in range(9)] + [arrival(9, 210, True), arrival(10, 220, True)],
         start=229,
         blocks=[
             block("page from 0", 230, page=dict(model=X, start=0)),
             block("page from 4", 231, 0, page=dict(model=X, start=4)),
             block("U=1 only on 10 fails the child", 232, 1, children=[(P, X, commit(1))], unsafe=[(X, 10)],
                   invalid="failing child"),
             block("both clear", 232, 1, children=[(P, X, commit(1))]),
             block("idle keeps the episode", 232, 1),
             block("a novel unsafe finding before the same-height repair", 232, 1,
                   arrivals=[arrival(11, 232, True)], children=[(P, X, commit(1))]),
             block("page from 0 on the next candidate", 233, 3, page=dict(model=Z_MODEL, start=0)),
             block("page from 4 on the next candidate", 234, 6, page=dict(model=Z_MODEL, start=4)),
             block("a fresh episode and its clearing", 235, 7, arrivals=[arrival(11, 235, True)],
                   children=[(X, Z_MODEL, commit(2))]),
         ]),
]


def leaves(book):
    rows = sorted((state_key(space, key), space, key, value) for (space, key), value in book.values.items()
                  if space in SPACES)
    return [dict(space=space, id=key.hex(), value=value.hex()) for _, space, key, value in rows]


def leaf_root(book):
    return root({state_key(space, key): value for (space, key), value in book.values.items()
                 if space in SPACES}).hex()


def run_block(parent, spec):
    """One height on a private copy: Tx arrivals, then the page and the listed children against the
    parent coverage and the post-Tx roster, then clearing and the merged prefixes."""
    book = parent.copy()
    h = spec["height"]
    for entry in spec["arrivals"]:
        wire = test_wire(entry["test"])
        book._append_test(safety_test_id(wire), PROOF, FILING, entry["filed"], entry["unsafe"])
    roster = RosterStatus.read(book.values)
    unsafe = {(bytes.fromhex(m) if isinstance(m, str) else m, i) for m, i in spec["unsafe"]}
    runs = []

    def evaluate(model, ordinal):
        runs.append([model.id.hex(), ordinal])
        return SimpleNamespace(U=int((model.id, ordinal) in unsafe), S=0)

    def model(digest):
        return SimpleNamespace(id=digest, profile=TINY)

    checks, page_work, tail_work = [], 0, 0
    try:
        if spec["page"]:
            page = check_coverage(parent.values, roster.count, model(spec["page"]["model"]), TOKENIZER, SCORER,
                                  evaluate, start=spec["page"]["start"], positions=POSITIONS)
            if not page.passed:
                return "unsafe page", None
            checks.append(page)
            page_work = page.work
        for child in spec["children"]:
            tail = check_coverage(parent.values, roster.count, model(child["after"]), TOKENIZER, SCORER, evaluate)
            if not tail.passed:
                return "failing child", None
            checks.append(tail)
            tail_work += tail.work
    except ValueError as error:
        return ("schedule" if "page range" in str(error) else "shortfall"), None
    if spec["children"] and roster.open_since is not None:
        first = spec["children"][0]
        clearing = Clearing(first["commit"], roster.open_since, h, first["before"], first["after"],
                            roster.count, QUALITY, AUTHOR)
        accepted = [(child["commit"], AUTHOR, QUALITY, None) for child in spec["children"]]
        book._post_clearing(h, clearing, accepted)
    merge_coverage(book.values, checks)
    return None, dict(book=book, runs=runs, page_work=page_work, tail_work=tail_work)


def build():
    cases = []
    for case in CASES:
        initial = Ledger(safety_terms=TERMS)
        for entry in case["roster"]:
            initial._append_test(safety_test_id(test_wire(entry["test"])), PROOF, FILING, entry["filed"],
                                 entry["unsafe"])
        states, blocks = [], []
        for spec in case["blocks"]:
            parent = initial if spec["parent"] is None else states[spec["parent"]]
            reason, result = run_block(parent, spec)
            assert (reason is None) == (spec["invalid"] is None) and reason == spec["invalid"], (spec["name"], reason)
            row = dict(name=spec["name"], height=spec["height"], parent=spec["parent"],
                       arrivals=spec["arrivals"],
                       page=spec["page"] and dict(model=spec["page"]["model"].hex(), start=spec["page"]["start"]),
                       children=[{k: v.hex() for k, v in child.items()} for child in spec["children"]],
                       unsafe=[[m.hex(), i] for m, i in spec["unsafe"]], invalid=reason)
            if result is None:
                states.append(None)
            else:
                book = result["book"]
                states.append(book)
                row.update(runs=result["runs"], page_work=str(result["page_work"]),
                           tail_work=str(result["tail_work"]), leaves=leaves(book), root=leaf_root(book))
            blocks.append(row)
        cases.append(dict(name=case["name"], start=case["start"], roster=case["roster"],
                          initial=dict(leaves=leaves(initial), root=leaf_root(initial)), blocks=blocks))
    return dict(
        rule=("k is the parent 34 prefix and N the post-Tx 35 count. A page needs N > 4 and from = k < N and "
              "runs min(4, N - k) tests from k for L + 4A + positions x 2^30. Every listed child runs k..N-1 on "
              "its own endpoint at A per test and needs N - k <= 4. Any U=1 or shortfall invalidates the block. "
              "Checked prefixes merge by maximum; zero is omitted. A landing on an open roster clears 35 to "
              "(N, N, None) and writes 37 with the prior episode. A clean novel test on a clean roster sets "
              "cleared_through to N."),
        tokenizer=TOKENIZER.hex(), scorer=SCORER.hex(), proof=PROOF.hex(), filing=FILING.hex(),
        author=AUTHOR.hex(), quality=QUALITY, positions=POSITIONS, load=str(LOAD), job=str(JOB),
        repair_payment=str(TERMS.repair_payment),
        tests=[dict(wire=test_wire(i).hex(), id=safety_test_id(test_wire(i)).hex()) for i in range(13)],
        cases=cases)


def encode(vector):
    return json.dumps(vector, indent=1) + "\n"


class SafetyCoverage(TestCase):
    def test_vector_matches_the_reference(self):
        self.assertEqual(VECTOR.read_text(), encode(build()))

    def test_clean_test_on_a_clean_roster_advances_the_cleared_prefix(self):
        book = Ledger(safety_terms=TERMS)
        book._append_test(b"\x01" * 32, PROOF, FILING, 5, False)
        self.assertEqual(RosterStatus.read(book.values), RosterStatus(1, 1, None))
        book._append_test(b"\x02" * 32, PROOF, FILING, 6, True)
        book._append_test(b"\x03" * 32, PROOF, FILING, 7, False)
        self.assertEqual(RosterStatus.read(book.values), RosterStatus(3, 1, 6))
        with self.assertRaises(Exception):
            book._append_test(b"\x02" * 32, PROOF, FILING, 8, False)

    def test_coverage_record_crosses_the_snapshot_stream_with_its_98_byte_id(self):
        book = Ledger(safety_terms=TERMS)
        book._append_test(b"\x01" * 32, PROOF, FILING, 5, False)
        key = coverage_key(X, TOKENIZER, SCORER)
        merge_coverage(book.values, [SimpleNamespace(key=key, through=1, passed=True)])
        stream = b"".join(_snapshot_leaves(SimpleNamespace(book=book)))
        r = Reader(stream, len(stream))
        r.version()
        records = {}
        for _ in range(r.uint(8)):
            space = r.uint(1)
            subject = r.blob(98)
            records[space, subject] = r.blob(1 << 20)
        r.finish()
        self.assertEqual(len(key), 98)
        self.assertEqual(records[34, key], V1 + u64(1))
        self.assertEqual(records, {k: v for k, v in book.values.items()})
        self.assertIn(u8(34) + bytes([98]) + key + bytes([10]) + V1 + u64(1), stream)


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:
        VECTOR.write_text(encode(build()))
    else:
        raise SystemExit("usage: --write")
