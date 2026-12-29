"""The Python row scanner against the shared column recipe and pinned vectors."""
from os import environ
from pathlib import Path
from runpy import run_path
from types import SimpleNamespace
from unittest import TestCase

from blake3 import blake3

from reference.py.nacre_ref import node_rows
from reference.py.nacre_ref.exam import Policy1Draw
from reference.py.nacre_ref.nbe import H, Reader, root
from reference.py.nacre_ref.outcome import Family, Plan, Registry
from reference.py.nacre_ref.verification import Comparison

REPO = Path(__file__).resolve().parents[3]
COLUMNS = REPO / "reference" / "traces-node" / "columns"
ref = SimpleNamespace(**run_path(str(COLUMNS / "recipe.py")))
VECTORS = COLUMNS / "columns.txt"


def layout_for(case):
    _, wide, scale, levels, enabled, *_, draw_pin, _ = case
    stored = ref.stored()
    jobs = tuple((kind,) for kind, _ in stored)
    ordinals = tuple(ordinal for _, ordinal in stored)
    recipes = [(kind, ordinal, 64 if kind >= 17 else 0) for kind, ordinal in stored]
    if not wide:
        return SimpleNamespace(id=ref.pin(draw_pin), jobs=jobs, ordinals=ordinals), recipes
    if scale is None:
        registry = Registry(tuple(Family(i, 1, int(i == 3), True) for i in range(32)))
        schedule = Plan(0, (0,) * 32).schedule(registry)
    else:
        registry = Registry(tuple(Family(i, 1, int(i == 3), i in enabled) for i in range(32)))
        schedule = Plan(scale, levels).schedule(registry)
    for band in schedule.bands:
        recipes += [(25, ordinal, band.output_ids) for ordinal in range(band.quota)]
    draw = Policy1Draw(ref.SEED, bytes(32), b"", ref.pin(draw_pin), schedule, jobs, ordinals, None)
    return draw, recipes


def build(case, rows=None):
    name, wide, *_, first, comparisons, _, model_pin = case
    draw, recipes = layout_for(case)
    if rows is None:
        rows = ref.panel(wide, recipes, first, comparisons)
    models = [ref.pin(model_pin + i) for i in range(comparisons + 1)]
    pairs = [Comparison(first + j, draw, SimpleNamespace(id=models[j]), SimpleNamespace(id=models[j + 1]))
             for j in range(comparisons)]
    layout = node_rows.RowLayout(draw)
    ids = []
    for j, comparison in enumerate(rows):
        prefix = (b"\x03\x00" if wide else b"\x02\x00") + draw.id + models[j] + models[j + 1]
        assert node_rows.result_prefix(layout, models[j], models[j + 1]) == prefix
        ids += [H("exam-result", prefix + row) for row in comparison]
    count = sum(map(len, rows))
    raw = ref.leb(count) + b"".join(b"".join(comparison) for comparison in rows)
    return SimpleNamespace(name=name, raw=raw, count=count, root=root(ids), pairs=pairs, rows=rows,
                           recipes=recipes, wide=wide, first=first)


def scan(panel, expected_root=None):
    reader = Reader(panel.raw)
    commitments = node_rows.scan_items(reader, panel.pairs, panel.count,
                                       panel.root if expected_root is None else expected_root)
    reader.finish()
    return commitments


def vector_lines():
    for case in ref.CASES:
        panel = build(case)
        digest = blake3(panel.raw, derive_key_context="nacre/v1/r13-list").hexdigest()
        yield f"{panel.name} {panel.count} {digest} {panel.root.hex()}"
        for j, commitment in enumerate(scan(panel)):
            yield (f"{panel.name} {panel.first + j} {commitment.start} {commitment.end} "
                   f"{commitment.before_scores.hex()} {commitment.after_scores.hex()}")


HEADER = ("# Commitment columns from nacre_ref.node_rows.scan_items on the recipe.py recipe.\n"
          "# case count list-digest item-root\n"
          "# case comparison start end before-scores after-scores\n")


class ColumnVectors(TestCase):
    def test_pinned_vectors_match_the_reference_scanner(self):
        text = HEADER + "".join(line + "\n" for line in vector_lines())
        if environ.get("NACRE_COLUMNS_WRITE"):
            VECTORS.write_text(text)
        self.assertEqual(VECTORS.read_text(), text)

    def test_shared_endpoint_and_root_mutations(self):
        case = next(case for case in ref.CASES if case[0] == "launch")
        clean = build(case)
        expected = scan(clean)
        check16 = next(p for p, (kind, _, _) in enumerate(clean.recipes) if kind == 16)
        guard = next(p for p, (kind, _, _) in enumerate(clean.recipes) if kind == 17)
        for position in (check16, guard, 1544 + 70):
            rows = [list(comparison) for comparison in clean.rows]
            kind, ordinal, cap = clean.recipes[position]
            left = list(ref.endpoint(kind, 1, position, cap))
            if kind == 16:
                left[1] = (left[1][0], ref.F - left[1][1])
            else:
                left[2] = (left[2][0] ^ 1,) + left[2][1:]
            right = ref.endpoint(kind, 2, position, cap)
            rows[1][position] = ref.row(True, 2, position, kind, ordinal, left, right, cap)
            with self.subTest(position=position), self.assertRaisesRegex(ValueError, "prefix result"):
                scan(build(case, rows))
        for bad_root in (H("merkle-leaf", clean.root), root(H("merkle-leaf", r) for r in [clean.root])):
            with self.assertRaisesRegex(ValueError, "item root"):
                scan(clean, bad_root)
        self.assertEqual(scan(clean), expected)
