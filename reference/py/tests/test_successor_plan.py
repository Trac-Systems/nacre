"""Migration preflight prices the Plan a successful outcome installs (spec 10 §6).

Both layouts under the predecessor terms price the parent's checked Plan on the
installed registry. The candidate under the successor terms prices the
successor catalog's registry with the Plan that outcome installs: an unchanged
registry carries the parent's Plan, a registry change keeps levels by ID at
scale zero, and a first enablement installs the initial Plan. The activation
call sites in replay.py pass the checked proposal's catalog.
"""
from dataclasses import replace
from types import MethodType, SimpleNamespace
from unittest import TestCase

from reference.py.nacre_ref import capacity, network, outcome, parameters, replay, staging, upgrade
from reference.py.nacre_ref.consensus import Pending
from reference.py.nacre_ref.model import Model, TINY

SETTINGS = parameters.inventory(active=True)
ALL = outcome.Registry(tuple(replace(family, enabled=True) for family in outcome.Registry.launch().families))
FEWER = outcome.Registry(tuple(replace(family, enabled=family.id != 3) for family in ALL.families))
OLD = Model(TINY)


def widened(width):
    dense, first, *rest = OLD.profile.configs
    return Model(OLD.profile.reconfigure((dense, replace(first, width=width), *rest)))


def parent(registry, plan):
    """A one-block parent with the real checked-Plan accessors of network.Parent."""
    p = SimpleNamespace(
        height=0, model=OLD,
        book=SimpleNamespace(settings=SETTINGS, bounties={},
                             exams=SimpleNamespace(base=SimpleNamespace(registry=registry)),
                             parameter=lambda file, name: SETTINGS[file, name][0]),
        controller=SimpleNamespace(capacity=capacity.Capacity(score=1), rules=staging.capacity_rules(SETTINGS),
                                   origin=0),
        outcome_difficulty=None if plan is None else outcome.Difficulty(plan, 0))
    p.ancestor = lambda _: p
    p.outcome_plan = MethodType(network.Parent.outcome_plan, p)
    p.outcome_successor = MethodType(network.Parent.outcome_successor, p)
    return p


def catalog(registry):
    return SimpleNamespace(registry=registry)


class SuccessorPlan(TestCase):
    def preflight(self, p, candidate, *, caps=upgrade.Caps(), **options):
        return staging.migration_preflight(p, candidate, (0, 0, 0), caps, **options)

    def test_registry_change_prices_the_successor_plan(self):
        # A small widening fits every schedule here. The parent's checked Plan
        # has scale 1 on all 32 families. The proposal disables family 3.
        candidate = widened(32)
        scaled = parent(ALL, outcome.Plan(1, (0,) * 32))
        carried = self.preflight(scaled, candidate)
        moved = self.preflight(scaled, candidate, catalog=catalog(FEWER))
        flat = self.preflight(parent(ALL, outcome.Plan.initial(ALL)), candidate)
        self.assertEqual(carried.work, moved.work)
        self.assertEqual(carried.reserves[0], moved.reserves[0])
        # The installed catalog keeps the scale-1 Plan. The successor registry
        # gets the carried levels at scale zero, which price like the initial Plan.
        self.assertEqual(carried.reserves[1], 167_563_927_487_702)
        self.assertEqual(moved.reserves[1], flat.reserves[1])
        self.assertEqual(moved.reserves[1], 30_203_775_304_918)
        # An unchanged registry carries the parent's Plan.
        same = self.preflight(scaled, candidate, catalog=catalog(ALL))
        self.assertEqual(same.reserves, carried.reserves)

        # Successor caps between the two prices: only the successor Plan fits.
        caps = upgrade.Caps(work=100_000_000_000_000)
        self.assertEqual(self.preflight(scaled, candidate, caps=caps, catalog=catalog(FEWER)).reserves,
                         moved.reserves)
        with self.assertRaisesRegex(ValueError, "migration forward work"):
            self.preflight(scaled, candidate, caps=caps)

    def test_candidate_is_also_checked_under_the_parent_plan(self):
        # The widened MoE probe (g4fixa item 6): at scale 1 the candidate does
        # not fit the predecessor budget, although the successor's scale-zero
        # schedule would.
        grown = widened(333_344)
        self.assertEqual(staging.changes(OLD, grown), (3199, 832_066_560))
        flat = self.preflight(parent(ALL, outcome.Plan.initial(ALL)), grown)
        self.assertEqual((flat.work, flat.reserves[1]), (104_513_417_297_664, 300_485_756_003_542))
        self.assertLess(flat.reserves[1], replay.prices(parent(ALL, None)).block)
        scaled = parent(ALL, outcome.Plan(1, (0,) * 32))
        for successor in (FEWER, ALL):
            with self.subTest(registry_change=successor is FEWER):
                with self.assertRaisesRegex(ValueError, "migration forward work"):
                    self.preflight(scaled, grown, catalog=catalog(successor))

    def test_first_enablement_and_missing_checked_plan(self):
        candidate = widened(32)
        off = parent(None, None)
        # Policy 0 to policy 1: the initial Plan, whose scale-zero schedule
        # prices like the small panel.
        small = self.preflight(off, candidate)
        first = self.preflight(off, candidate, catalog=catalog(ALL))
        self.assertEqual(first, small)
        self.assertEqual(first.reserves[1], self.preflight(parent(ALL, outcome.Plan.initial(ALL)),
                                                           candidate).reserves[1])
        # An active parent without its checked Plan waits.
        with self.assertRaises(Pending):
            self.preflight(parent(ALL, None), candidate, catalog=catalog(FEWER))

    def test_activation_sites_pass_the_checked_catalog(self):
        checked = SimpleNamespace(catalog=catalog(FEWER))
        activation = replay.Activation(None, checked=checked)
        self.assertIs(replay.successor_catalog(activation), checked.catalog)
        # A failed framing drops the installed catalog but prices the same
        # proposal (migration_outcome keeps `checked`).
        failed = replace(activation, catalog=None)
        self.assertIs(replay.successor_catalog(failed), checked.catalog)
        self.assertIsNone(replay.successor_catalog(replay.Activation(None)))
