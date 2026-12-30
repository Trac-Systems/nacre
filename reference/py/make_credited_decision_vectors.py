"""Write the credited decision vectors the Rust order suite compares with.

Every case runs the reference `admit_edit` (node_stats.py) over one record
(S, record low, S'), a measured D, se and guard result, and one listed claim.
The honest claim is (D, C, max(0, D + C - K)); a few records also list the
claims one off in each field and a claim for another model. Run from
reference/py and pass the output path; `--no-growth` leaves out the growth
records and qualities (the vectors before the 04 growth charge).
"""
import sys
from json import dumps
from random import Random
from types import SimpleNamespace

from nacre_ref.edits import GROWTH_CELLS, credit, growth_charge
from nacre_ref.node_stats import admit_edit

FLOOR, Z_SCORE, T = 4295, 8, 1281
MIN_I64, MAX_I64, MAX_U64 = -(1 << 63), (1 << 63) - 1, (1 << 64) - 1
QUALITIES = (MIN_I64, -1, 0, 1, 15, 16, 4294, 4295, 4296, 4300, 4310, 4311, 4312, MAX_I64)
# K + Floor - 1, K + Floor and K + Floor + 1 for the growth records below,
# and K and K + 1 for the launch expert.
GROWTH_QUALITIES = (154, 155, 4448, 4449, 4450, 15027, 15028, 15029)
RECORDS = (
    (128100, 128100, 128100),
    (128100, 128100, 153720),
    (153720, 128100, 128100),
    (153720, 128100, 124257),
    (128100, 128100, 127315),
    (128100, 128100, 126820),
    (128100, 128100, 126819),
    (128100, 128100, 126818),
    (10000000, 10000000, 9213055),
    (10000000, 10000000, 4491385),
    (128100, 124257, 125538),
    (10000000, 10000000, 4499386),
    (10000000, 10000000, 4498105),
    (10000000, 10000000, 4496824),
)
GROWTH_RECORDS = (
    # One added cell, exactly five ticks and just over five ticks below
    # GrowthCells: K = 1, 5 and 6.
    (128100, 128100, 128101),
    (128100, 128100, 128100 + 5 * 5124),
    (128100, 128100, 128100 + 5 * 5124 + 1),
    # One launch expert at GrowthCells (K = 154), +10% there (K = 10733)
    # and +10% at ten times it (K = 4982).
    (GROWTH_CELLS, GROWTH_CELLS, GROWTH_CELLS + 786945),
    (GROWTH_CELLS, GROWTH_CELLS, GROWTH_CELLS + 54991347),
    (10 * GROWTH_CELLS, 10 * GROWTH_CELLS, 11 * GROWTH_CELLS),
)
PERTURBED = ((128100, 128100, 114009), (128100, 128100, 115290), (128100, 128100, 112728))
GROWTH_PERTURBED = ((GROWTH_CELLS, GROWTH_CELLS, GROWTH_CELLS + 786945),)
AFTER, OTHER = "after", "other"
# The 04 walk pays K = 5 and 6 on its two growth steps above the floor.
WALK_QUALITY = 4301


def outcome(record, tick, quality, se, guards, claim, matches, growth):
    size, minimum, after = record
    pair = SimpleNamespace(before=SimpleNamespace(size=size), after=SimpleNamespace(size=after, id=AFTER))
    listed = SimpleNamespace(after=AFTER if matches else OTHER, quality=claim[0], credit=claim[1], gain=claim[2])
    statistics = dict(D=quality, guards_pass=guards, threshold=FLOOR + Z_SCORE * se)
    try:
        gain, low = admit_edit(pair, listed, minimum, statistics, cells_per_tick=tick,
                               growth=None if not growth else (GROWTH_CELLS, 5124))
    except ValueError as error:
        return dict(error=str(error))
    return dict(ok=[gain, low])


def case(record, tick, quality, se, guards, claim, growth, matches=True):
    return dict(record=list(record), tick=tick, quality=quality, se=se, guards=guards, claim=list(claim),
                claim_after_matches=matches, python=outcome(record, tick, quality, se, guards, claim, matches, growth))


def honest(record, quality, growth, tick=T):
    size, minimum, after = record
    amount = credit(minimum, after, tick)[0]
    charge = growth_charge(size, after) if growth else 0
    return quality, amount, max(0, quality + amount - charge)


def vectors(growth=True):
    cases = []
    records = RECORDS + (GROWTH_RECORDS if growth else ())
    qualities = sorted(QUALITIES + (GROWTH_QUALITIES if growth else ()))
    for record in records:
        for quality in qualities:
            for se in (0, 1, 2):
                for guards in (True, False):
                    cases.append(case(record, T, quality, se, guards, honest(record, quality, growth), growth))
    for record, quality in tuple((r, 4300) for r in PERTURBED) + tuple(
            (r, 4449) for r in (GROWTH_PERTURBED if growth else ())):
        d, c, g = honest(record, quality, growth)
        for claim in ((d, c, g), (d - 1, c, g), (d + 1, c, g), (d, c - 1, g), (d, c + 1, g),
                      (d, c, g - 1), (d, c, g + 1)):
            if min(claim[1:]) >= 0:  # credit and gain are u64
                cases.append(case(record, T, quality, 2, True, claim, growth))
        cases.append(case(record, T, quality, 2, True, (d, c, g), growth, matches=False))
    for low in ((1 << 63) + 1, (1 << 63) + 2):
        cases.append(case((low, low, 1), 1, MAX_I64, 0, True, (MAX_I64, low - 1, MAX_U64), growth))
    for low in (23630279158421935620101, 23630279158421935620100):
        cases.append(case((low, low, 5), T, 0, 0, True, (0, MAX_U64, MAX_U64), growth))
    walk, size, minimum = [], 100 * T, 100 * T
    for after in (120 * T, 100 * T, 97 * T, 120 * T, 97 * T):
        _, amount, gain = honest((size, minimum, after), WALK_QUALITY if growth else 4295, growth)
        minimum = min(minimum, after)
        walk.append([after, amount, gain, minimum])
        size = after
    source = "reference/py/nacre_ref/node_stats.py admit_edit and edits.py prune_gain/credit"
    if not growth:
        return dict(source=source, floor=FLOOR, z_score=Z_SCORE, cases=cases, walk=walk)
    return dict(source=source + "/growth_charge", floor=FLOOR, z_score=Z_SCORE, cases=cases, walk=walk,
                charges=charges())


def charges(count=1000, seed=20261230):
    """K for `count` seeded (S, S') pairs below the 2^75 manifest bound, each
    side of a random bit length so that small, launch-sized and huge sizes
    and both growth and shrink all occur."""
    rng = Random(seed)
    pairs = []
    for _ in range(count):
        size, after = (rng.getrandbits(rng.randint(1, 75)) for _ in range(2))
        pairs.append([size, after, growth_charge(size, after)])
    return pairs


if __name__ == "__main__":
    growth = "--no-growth" not in sys.argv[2:]
    with open(sys.argv[1], "w") as out:
        out.write(dumps(vectors(growth), separators=(",", ":")))
