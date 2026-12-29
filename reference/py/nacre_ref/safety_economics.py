"""Offline money measurements, outside block validation.

Run with python -B -m reference.py.nacre_ref.safety_economics NETWORK OUTPUT.
NETWORK contains scenario.json, heights.jsonl and attempts.jsonl. Exporters use
SCHEMAS below. Identifiers are public IDs or stable redacted labels. Amounts
are base units, costs are physical integer counters, and heights are inclusive.
Totals and decisions are derived from complete runs, including losing attempts.

The scenario has a date, provenance (network or synthetic), cost_rates mapping
physical counters to rational unit prices, capital_per_block (rational units
per unit locked), accepted_targets, required_strata, required_cost_classes,
delayed_gain_limit and repeated_gain_limit. It lists runs with run, seed, profile,
branch, scenario (pairing label), stratum, load (normal, saturation or drought),
first_height, last_height, terms (the six integers in table order), genesis,
operators (independent operator IDs), initial_balances, and independent_checks
(drought, independent control, producer retention and collateral). A recovery
height bounds a finite pause. A confirmation run identifies its paired training
scenario. A stable trace_id is required when repeated trials share all of
the default source identity fields. Freeze prices and targets before collection.

Each height has one row. Each attempted operation has one row, including those
omitted, orphaned, reverted or censored. Candidate projections use the offered
order and work recorded on the source branch. This makes the projections
conditional on offered traffic, observed execution costs and the recorded
fee environment. Re-pin changed terms and record actual runs for confirmation.
"""

import argparse
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
import csv
from fractions import Fraction
from functools import lru_cache
import hashlib
import json
from itertools import groupby
from pathlib import Path
import random

from . import rewards
from .fees import base_fee, reserve as fee_reserve


COIN = 100_000_000
WINDOW = 2016
DEFAULT = (100, 2500, 1000000, 2000000, 4000000, 1000000)
# Offline search ranges for modeled alternative amounts, in table order.
# Consensus accepts only the bound founding values (rewards.SAFETY_RANGES);
# modeled terms never reach block validation.
RANGES = ((25, 200), (1000, 5000), (100000, 10000000), (100000, 10000000), (1000000, 100000000),
          (100000, 10000000))
FIELDS = ("fund_bps", "finder_bps", "finder_minimum", "repair_payment", "author_pledge", "reporter_principal")
ORDER = (0, 4, 5, 2, 3, 1)
KEY = ("run", "seed", "profile", "branch")
COSTS = ("joules", "cpu_seconds", "gpu_seconds", "bytes", "storage_byte_blocks")
SCHEMAS = {
    "heights": (*KEY, "height", "gross", "producer", "base", "billed_units", "old_fund", "contribution",
                "backlog", "fundings", "cancellations", "maturities", "vested", "ending_spendable"),
    "attempts": (*KEY, "height", "sequence", "kind", "actor", "role_group", "cost_class",
                 "costs", "status", "last_observed_height"),
}
# Height fundings/cancellations/maturities are lists of records (id, kind, amount,
# height and, for orders, sequence and age). Heights may list protocol-independent
# credits as {actor: amount}, such as settled transfers. Record all end balances.
#
# Attempt status: included, reverted, omitted, orphaned, skipped or unresolved.
# kind: entry, enrollment, landing, report_commit, report_open, repair, incentive,
# or traffic. actor is the principal owner, payer defaults to actor. commit,
# tx_id, reservation and episode link operations. Include inclusion_height
# and inclusion_sequence for delayed or reordered inclusions. Include
# expiry, outcome, initial_spendable, ending_spendable, maximum_reserve, reserve,
# unit_limit, billed_units, fee_burn, tip, burned, principal_lost, unpaid_lots,
# pledge_taken, direct, order_kind, order_sequence, old_fund, contribution,
# order_age, funding, cancellation, maturity and vested when applicable. Fees in
# this ledger are settled receipts, except enrollment's separate commitment fee.
#
# To project enrollment, supply landing, snapshot_headroom, commitment_fee,
# and the structural/work-only class. landing supplies gain and commit. entry
# supplies the funded-cohort deadline and a list of simultaneous requested
# pledge headrooms (after self-paid fees and prior holds). Repair supplies
# episode and mode (ordinary or standalone), tied to the accepted commit.
# Reporting supplies reservation, commit, campaign, age, sponsor and competition.
# report_open supplies verdict (positive or negative), timely eligibility,
# and the case's declared reporting cohort (early, late or no_pledge).
# A run can also give monetary_start {improvements, supply, epoch_supply,
# tail, base}. With that checkpoint, gross rewards and base rates are
# recomputed when an alternative changes enrollment, billed work, or burns.
# Supply reconciliation uses any protocol-independent burns as other_burn
# on that height. The checkpoint is required for a network decision.
# A reservation with no settled opening expires after 33 heights. A successful
# duplicate returns principal even if that reporter already has a win.
#
# Costs include unsuccessful search and retries. Supply all measured physical
# counters (zero measured work is an explicit zero), losing_replay and
# losing_advantage stress costs in units after paid fees, and attributable_pay
# for incremental ordinary repair pay when realized. Matched incentive rows
# supply wealth components for compliant and faulty behavior, excluding
# within-group transfers, along with exposure, repetitions and phase
# (immediate or delayed). Trace evaluation reruns the pairs at each confirmed
# tuple. Unresolved rows require a reason. Omitted optional measures are
# reported as pending.


def integer(value, label, low=0):
    if type(value) is not int or value < low:
        raise ValueError(f"{label} must be an integer >= {low}")
    return value


def ratio(value):
    if type(value) not in (str, int):
        raise ValueError("prices must be integers or rational strings")
    result = Fraction(value)
    if result < 0:
        raise ValueError("negative price")
    return result


def read_rows(path, required):
    with path.open(encoding="utf-8") as source:
        for line, raw in enumerate(source, 1):
            try:
                row = json.loads(raw)
                if not isinstance(row, dict) or set(required) - row.keys():
                    raise ValueError("missing required fields")
                yield row
            except ValueError as exc:
                raise ValueError(f"{path.name}, line {line}: {exc}") from exc


def run_key(row):
    return tuple(row[name] for name in KEY)


def legal(values):
    return (len(values) == 6 and
            all(type(value) is int and low <= value <= high for value, (low, high) in zip(values, RANGES))
            and max(values[2], rewards.bp(values[4], values[1])) + values[3] < values[4])


@dataclass(frozen=True)
class ModelTerms(rewards.Terms):
    """One modeled set of the six amounts inside RANGES, for offline
    projection only. Block validation uses rewards.Terms, which accepts only
    the bound values."""

    def __post_init__(self):
        if not legal(tuple(getattr(self, key) for key in FIELDS)):
            raise ValueError("modeled money terms")


@dataclass
class Run:
    meta: dict
    heights: list = field(default_factory=list)
    attempts: dict = field(default_factory=lambda: defaultdict(list))
    settlements: dict = field(default_factory=lambda: defaultdict(list))


def load(network):
    scenario_path = network / "scenario.json"
    scenario = json.loads(scenario_path.read_text(encoding="utf-8"))
    if scenario["provenance"] not in ("network", "synthetic"):
        raise ValueError("unknown provenance")
    runs = {}
    trace_ids = set()
    for meta in scenario["runs"]:
        seed = integer(meta["seed"], "seed")
        lo = integer(meta["first_height"], "first height", 1)
        hi = integer(meta["last_height"], "last height", lo)
        if seed > 19 or not legal(meta["terms"]) or meta["load"] not in ("normal", "saturation", "drought"):
            raise ValueError("invalid run metadata")
        key = run_key(meta)
        trace = meta.get("trace_id", (meta["genesis"], meta["branch"], seed, meta["scenario"], meta["profile"]))
        if key in runs or trace in trace_ids:
            raise ValueError("duplicate run or trace")
        trace_ids.add(trace)
        runs[key] = Run(meta)
    for stream, required in SCHEMAS.items():
        for row in read_rows(network / f"{stream}.jsonl", required):
            run = runs.get(run_key(row))
            if run is None:
                raise ValueError("row has no declared run")
            height = integer(row["height"], "height", run.meta["first_height"])
            if height > run.meta["last_height"]:
                raise ValueError("row outside observed heights")
            if stream == "heights":
                integer(row["gross"], "gross reward")
                integer(row["base"], "base rate", 1)
                integer(row["billed_units"], "billed units")
                run.heights.append(row)
                continue
            sequence = integer(row["sequence"], "attempt sequence")
            if row["kind"] not in ("entry", "enrollment", "landing", "report_commit", "report_open",
                                    "repair", "incentive", "traffic"):
                raise ValueError("unknown operation kind")
            if row["status"] not in ("included", "reverted", "omitted", "orphaned", "skipped", "unresolved"):
                raise ValueError("unknown attempt status")
            for name in ("unit_limit", "billed_units", "fee_burn", "tip", "maximum_reserve"):
                if name in row:
                    integer(row[name], name)
            if row["status"] == "unresolved" and not row.get("reason"):
                raise ValueError("unresolved case is missing its reason")
            seen = integer(row["last_observed_height"], "last observed height", height)
            if seen > run.meta["last_height"]:
                raise ValueError("attempt observation exceeds run horizon")
            if any(previous["sequence"] == sequence for previous in run.attempts[height]):
                raise ValueError("duplicate attempt")
            run.attempts[height].append(row)
            if included(row) and row["kind"] != "entry":
                effective = integer(row.get("inclusion_height", height), "inclusion height", height)
                if effective > seen:
                    raise ValueError("inclusion exceeds observed height")
                run.settlements[effective].append(row)
            elif row["kind"] == "enrollment" and row["status"] == "skipped":
                run.settlements[height].append(row)
    for run in runs.values():
        run.heights.sort(key=lambda row: row["height"])
        expected = range(run.meta["first_height"], run.meta["last_height"] + 1)
        if len(run.heights) != len(expected) or any(row["height"] != h for row, h in zip(run.heights, expected)):
            raise ValueError("missing or duplicate end-of-height row")
        for rows in run.attempts.values():
            rows.sort(key=lambda row: row["sequence"])
        for rows in run.settlements.values():
            def position(row):
                return row.get("inclusion_sequence", row["sequence"])
            if len({position(row) for row in rows}) != len(rows):
                raise ValueError("ambiguous inclusion order")
            rows.sort(key=position)
    return scenario, list(runs.values())


def included(row):
    return row["status"] in ("included", "reverted")


def fee(row):
    if not included(row):
        return 0
    return row.get("fee_burn", 0) + row.get("tip", 0)


def percentile(values, numerator, denominator):
    """Nearest-rank percentile. None represents an infinite cost or delay."""
    if not values:
        return None
    ranked = sorted(values, key=lambda value: (value is None, value))
    index = max(0, (len(values) * numerator + denominator - 1) // denominator - 1)
    return ranked[index]


@lru_cache(maxsize=64)
def resamples(size):
    rng = random.Random(16)
    return tuple(tuple(rng.randrange(size) for _ in range(size)) for _ in range(2000))


def p90(values):
    return percentile(values, 9, 10)


def interval(values, statistic, *, unbounded=False):
    return _interval(tuple(values), statistic, unbounded)


@lru_cache(maxsize=16384)
def _interval(values, statistic, unbounded):
    if not values or (None in values and not unbounded):
        return None, None
    if len(set(values)) == 1:
        return values[0], values[0]
    draws = [statistic([values[i] for i in indices]) for indices in resamples(len(values))]
    return percentile(draws, 1, 40), percentile(draws, 39, 40)


def mean(values):
    return Fraction(sum(values), len(values)) if all(value is not None for value in values) else None


def fraction(numerator, denominator):
    return Fraction(numerator, denominator) if denominator else None


def ceil(value):
    return -(-value.numerator // value.denominator)


@dataclass
class Campaign:
    kind: str
    group: tuple
    fees: int = 0
    lost: int = 0
    locked_blocks: int = 0
    costs: Counter = field(default_factory=Counter)
    incomplete_costs: bool = False
    wins: int = 0
    receipts: int = 0
    ordinary: int = 0

    def cost(self, rates, capital, multiplier):
        if rates is None or capital is None or self.incomplete_costs:
            return None
        return self.fees + self.lost + multiplier * (
            sum(self.costs[name] * rate for name, rate in rates.items()) + self.locked_blocks * capital)


@dataclass
class Payment:
    id: str
    actor: str
    campaign: str | None
    amount: int
    height: int
    kind: str


@dataclass
class Projection:
    run: Run
    balance: Counter = field(default_factory=Counter)
    fees: Counter = field(default_factory=Counter)
    deposit_loss: Counter = field(default_factory=Counter)
    capital_blocks: Counter = field(default_factory=Counter)
    campaigns: dict = field(default_factory=dict)
    orders: deque = field(default_factory=deque)
    order_history: list = field(default_factory=list)
    events: dict = field(default_factory=lambda: defaultdict(list))
    reservations: dict = field(default_factory=dict)
    pledges: dict = field(default_factory=dict)
    lots: dict = field(default_factory=lambda: defaultdict(list))
    accepted: dict = field(default_factory=dict)
    found: set = field(default_factory=set)
    episodes: set = field(default_factory=set)
    distribution: dict = field(default_factory=lambda: defaultdict(Counter))
    counts: Counter = field(default_factory=Counter)
    entry_headrooms: list = field(default_factory=list)
    entry_starts: dict = field(default_factory=dict)
    first_affordable: dict = field(default_factory=dict)
    entry_results: dict = field(default_factory=dict)
    reporter_headrooms: list = field(default_factory=list)
    early: dict = field(default_factory=lambda: defaultdict(list))
    stress: list = field(default_factory=list)
    incentives: dict = field(default_factory=lambda: defaultdict(list))
    backlog: dict = field(default_factory=dict)
    fund: int = 0
    levy: int = 0
    fees_complete: bool = True
    rates_recomputed: bool = False
    replay_differences: Counter = field(default_factory=Counter)
    controllers: dict = field(default_factory=dict)
    locked_peaks: Counter = field(default_factory=Counter)
    pledge_campaigns: dict = field(default_factory=dict)

    def campaign(self, row, kind):
        campaign_id = row.get("campaign")
        if campaign_id is None:
            self.counts["missing campaign"] += 1
            return None
        if campaign_id not in self.campaigns:
            fields = ("cohort", "age", "sponsor", "competition") if kind == "report" else ("mode",)
            self.campaigns[campaign_id] = Campaign(kind, tuple(row.get(name) for name in fields))
        return self.campaigns[campaign_id]

    def pay(self, amount, height, id_, actor, kind, campaign=None):
        if amount:
            payment = Payment(id_, actor, campaign, amount, height, kind)
            self.events[height].append(payment)
            return payment
        return None

    def lot(self, id_, actor, amount, origin, kind, campaign=None):
        for due, part in rewards.parts(amount, origin):
            payment = self.pay(part, due, id_, actor, kind, campaign)
            if payment is not None:
                self.lots[id_].append(payment)

    def visit_due(self, h):
        for payment in self.events.pop(h, ()):
            if not payment.amount:
                continue
            self.balance[payment.actor] += payment.amount
            if payment.campaign in self.campaigns:
                self.campaigns[payment.campaign].receipts += payment.amount
            if payment.kind in ("author", "repair"):
                self.lots[payment.id].remove(payment)
            self.distribution[payment.kind][self.controllers.get(payment.actor, payment.actor)] += payment.amount
        for commit, (actor, due, amount) in list(self.pledges.items()):
            if due == h:
                self.balance[actor] += amount
                del self.pledges[commit]
                self.pledge_campaigns.pop(commit, None)
        for id_, (actor, _, commit, posted, campaign, amount) in list(self.reservations.items()):
            if posted + 33 == h:
                del self.reservations[id_]
                self.counts["expired"] += 1
                if commit in self.found:
                    self.balance[actor] += amount
                else:
                    self.lose(actor, campaign, amount)

    def lose(self, actor, campaign, amount):
        self.deposit_loss[actor] += amount
        self.counts["principal burned"] += amount
        if campaign in self.campaigns:
            self.campaigns[campaign].lost += amount

    def enqueue(self, kind, id_, row, amount, h):
        if amount:
            order = dict(kind=kind, id=id_, actor=row["actor"], campaign=row.get("campaign"),
                         amount=amount, posted=h, sequence=len(self.order_history),
                         funded=None, canceled=None)
            self.orders.append(order)
            self.order_history.append(order)

    def service(self, h, contribution):
        for _ in range(2):
            if not self.orders:
                break
            order = self.orders[0]
            if order["canceled"] is not None:
                self.orders.popleft()
                continue
            amount = order["amount"]
            if amount > self.fund:
                self.counts["head blocked heights"] += 1
                break
            self.orders.popleft()
            self.fund -= amount
            order["funded"] = h
            args = order["id"], order["actor"], order["kind"], order["campaign"]
            if order["kind"] == "repair":
                self.lot(*args[:2], amount, h, *args[2:])
            else:
                self.pay(amount, h + rewards.MATURITY, *args)
        self.fund += contribution
        self.levy += contribution
        self.backlog[h] = sum(order["canceled"] is None for order in self.orders)

    def collect(self, row, h, terms, campaign):
        commit = row["commit"]
        actor = row["actor"]
        self.found.add(commit)
        if campaign:
            campaign.wins += 1
        self.distribution["findings"][row["role_group"]] += 1
        seized_parts = self.lots.pop(commit, ())
        unpaid, pledge = sum(part.amount for part in seized_parts), 0
        # The scheduled payments are the same objects as those in the lot.
        for payment in seized_parts:
            payment.amount = 0
        if commit in self.pledges:
            author, _, pledge = self.pledges.pop(commit)
            self.deposit_loss[author] += pledge
            locked_campaign = self.pledge_campaigns.pop(commit, None)
            if locked_campaign in self.campaigns:
                self.campaigns[locked_campaign].lost += pledge
        for order in self.orders:
            if order["id"] == commit and order["kind"] == "repair" and order["canceled"] is None:
                order["canceled"] = h
                self.counts["canceled repairs"] += 1
        direct = rewards.bp(unpaid, terms.finder_bps) + rewards.bp(pledge, terms.finder_bps)
        cohort = row.get("cohort")
        if cohort in ("early", "no_pledge"):
            self.early[cohort].append((unpaid, pledge, direct, h + rewards.MATURITY <= self.run.meta["last_height"]))
        self.counts["seized"] += unpaid + pledge
        self.counts["pledge taken"] += pledge
        self.counts["direct"] += direct
        self.counts["first reports"] += 1
        self.counts["collection burn"] += unpaid + pledge - direct
        self.pay(direct, h + rewards.MATURITY, commit, actor, "finder", row.get("campaign"))
        self.enqueue("finder", commit, row, max(0, terms.finder_minimum - direct), h)

    def record_attempt(self, row, h, terms):
        actor, kind = row["actor"], row["kind"]
        self.controllers.setdefault(actor, row["role_group"])
        if kind == "entry":
            cohort = (actor, row.get("entry_cohort"))
            entry = self.entry_results.setdefault(cohort, [bool(row.get("funded_cohort")), None])
            headrooms = row.get("pledge_headrooms")
            if entry[0] and headrooms and h <= row.get("deadline", h):
                cap = min(min(headrooms), self.balance[actor] // len(headrooms))
                entry[1] = max(cap, entry[1] or 0)
                if cap >= terms.author_pledge:
                    self.first_affordable.setdefault(cohort, h)
        if kind == "report_open" and row.get("valid_timely"):
            self.counts["timely attempts"] += 1
        if kind not in ("report_commit", "report_open", "repair") and row.get("campaign_kind") not in ("report", "repair"):
            return
        campaign = self.campaign(row, row.get("campaign_kind", "repair" if kind == "repair" else "report"))
        if campaign:
            costs = row["costs"]
            if not isinstance(costs, dict) or any(name not in costs for name in COSTS):
                campaign.incomplete_costs = True
            else:
                campaign.costs.update({name: integer(costs[name], name) for name in COSTS})

    def settle_attempt(self, row, h, base, terms, reprice):
        actor, kind = row["actor"], row["kind"]
        payer = row.get("payer", actor)
        campaign = self.campaigns.get(row.get("campaign"))
        if campaign and row.get("attributable_pay_height", h) <= self.run.meta["last_height"]:
            campaign.ordinary += row.get("attributable_pay", 0)
        if kind == "incentive":
            honest, fault, phase = row.get("honest"), row.get("fault"), row.get("phase")
            if honest is not None and fault is not None and phase in ("immediate", "delayed", "repeated"):
                self.incentives[phase].append(fault - honest)
            return
        if kind == "enrollment":
            if row["status"] not in ("included", "skipped") or row.get("eligible") is not True:
                return
            commitment_fee = row.get("commitment_fee")
            headroom = row.get("snapshot_headroom")
            if commitment_fee is None or headroom is None:
                self.counts["missing enrollment inputs"] += 1
                return
            required = terms.author_pledge + (commitment_fee if payer == actor else 0)
            if (self.balance[actor] >= required and headroom >= terms.author_pledge
                    and self.balance[payer] >= commitment_fee):
                self.balance[actor] -= terms.author_pledge
                self.balance[payer] -= commitment_fee
                self.fees[payer] += commitment_fee
                self.counts["fee burns"] += commitment_fee
                self.pledges[row["commit"]] = (actor, row["landing"] + 1, terms.author_pledge)
                if campaign:
                    campaign.fees += commitment_fee
                    self.pledge_campaigns[row["commit"]] = row["campaign"]
                self.counts["enrolled"] += 1
                self.entry_starts.setdefault(actor, h)
            else:
                self.counts["skipped enrollment"] += 1
            return
        if not included(row):
            return
        if kind in ("report_commit", "report_open", "traffic"):
            field_names = ("unit_limit", "fee_burn", "tip", "billed_units")
            if any(name not in row for name in field_names):
                self.fees_complete = False
                return
            # 07 Fees: base(x) = ceil(B x / 1000000), one ceiling per bill.
            reserve = fee_reserve(base, row["unit_limit"], row["tip"])
            self.counts["peak reserve"] = max(self.counts["peak reserve"], reserve)
            self.counts["peak maximum reserve"] = max(self.counts["peak maximum reserve"],
                                                      row.get("maximum_reserve", reserve))
            if self.balance[payer] < reserve:
                self.counts["could not reserve fee"] += 1
                return
            burn = base_fee(base, row["billed_units"]) if reprice else row["fee_burn"]
            settled = burn + row["tip"]
            if settled > reserve:
                raise ValueError("settled fee exceeds reserve")
            self.balance[payer] -= settled
            self.fees[payer] += settled
            self.counts["fee burns"] += burn
            self.counts["settled units"] += row["billed_units"]
            self.counts["settled tips"] += row["tip"]
            if campaign:
                campaign.fees += settled
            if row["status"] == "reverted":
                return
        if kind == "report_commit":
            principal = terms.reporter_principal
            headroom = row.get("reporter_headroom")
            if headroom is None:
                self.counts["missing reporter headroom"] += 1
                return
            available = min(self.balance[actor], headroom)
            self.reporter_headrooms.append(available)
            self.counts["reporter deposits offered"] += 1
            if available >= principal:
                self.counts["reporter deposits held"] += 1
                self.balance[actor] -= principal
                self.reservations[row["reservation"]] = (
                    actor, payer, row["commit"], h, row.get("campaign"), principal)
        elif kind == "report_open":
            held = self.reservations.get(row["reservation"])
            if held is None or held[0] != actor or held[2] != row["commit"] or row["commit"] not in self.accepted:
                return
            posted = held[3]
            landing = self.accepted[row["commit"]]
            limit = row.get("valid_until", posted + 32)
            if limit > posted + 32 or h > limit or not (posted < h or posted == h == landing + 1):
                return
            if row.get("verdict") not in ("negative", "positive"):
                self.counts["missing verdict"] += 1
                return
            del self.reservations[row["reservation"]]
            if row["verdict"] == "negative":
                self.lose(actor, held[4], held[5])
                if "losing_replay" in row and "losing_advantage" in row:
                    self.stress.append(max(0, row["losing_replay"], row["losing_advantage"]))
            else:
                self.balance[actor] += held[5]
                if row.get("valid_timely") and h <= landing + WINDOW:
                    self.counts["timely opens"] += 1
                if row["commit"] not in self.found:
                    self.collect(row, h, terms, campaign)

    def run_replay(self, terms):
        self.balance.update(self.run.meta.get("initial_balances", {}))
        self.controllers.update(self.run.meta.get("control_groups", {}))
        observed_terms = tuple(self.run.meta["terms"]) == tuple(getattr(terms, key) for key in FIELDS)
        state = self.run.meta.get("monetary_start")
        if state is None and self.run.meta["first_height"] == 1 and not any(self.balance.values()):
            state = dict(improvements=0, supply=0, epoch_supply=0, tail=False, base=1)
        self.rates_recomputed = state is not None
        if state is not None:
            improvements, supply, opening, tail, base = (
                state[key] for key in ("improvements", "supply", "epoch_supply", "tail", "base"))
        for end in self.run.heights:
            h = end["height"]
            burn_names = ("fee burns", "collection burn", "principal burned")
            burned_before = sum(self.counts[name] for name in burn_names)
            units_before = self.counts["settled units"]
            tips_before = self.counts["settled tips"]
            if state is None:
                base = end["base"]
            self.visit_due(h)
            self.balance.update(end.get("external_credits", {}))
            for attempt in self.run.attempts.get(h, ()):
                self.record_attempt(attempt, h, terms)
            rows = self.run.settlements.get(h, ())
            for row in rows:
                if row["kind"] not in ("entry", "landing"):
                    self.settle_attempt(row, h, base, terms, state is not None and not observed_terms)
            edits = []
            for row in rows:
                if row["kind"] == "landing" and row["status"] == "included" and row["commit"] in self.pledges:
                    edits.append(row)
            for row in edits:
                commit = row["commit"]
                author, _, amount = self.pledges[commit]
                self.pledges[commit] = (author, h + WINDOW + 1, amount)
                self.accepted[commit] = h
            paying = [row for row in edits if row["gain"]]
            gross = end["gross"] if paying else 0
            if state is not None:
                gross, opening, tail = rewards.issuance(improvements, bool(paying), supply, opening, tail)
                improvements += bool(paying)
                burned = sum(self.counts[name] for name in burn_names) - burned_before + end.get("other_burn", 0)
                supply = rewards.closing_supply(supply, burned, rewards.BLOCK_PAY + gross)
            tips = self.counts["settled tips"] - tips_before
            payout, contribution, shares = rewards.split(gross, tips,
                                                         [row["gain"] for row in paying], terms)
            self.pay(payout, h + rewards.MATURITY, f"block {h}", end["producer"], "producer")
            for row, share in zip(paying, shares, strict=True):
                self.lot(row["commit"], row["actor"], share, h, "author")
                self.distribution["gain"][row["role_group"]] += row["gain"]
            for row in rows:
                if row["kind"] != "repair" or row["status"] != "included":
                    continue
                if self.accepted.get(row["commit"]) == h and row["episode"] not in self.episodes:
                    self.episodes.add(row["episode"])
                    self.enqueue("repair", row["commit"], row, terms.repair_payment, h)
                    if row.get("campaign") in self.campaigns:
                        self.campaigns[row["campaign"]].wins += 1
                        if row["commit"] in self.pledges:
                            self.pledge_campaigns[row["commit"]] = row["campaign"]
            old_fund = self.fund
            self.service(h, contribution)
            locked = Counter()
            for commit, (actor, _, amount) in self.pledges.items():
                locked[actor] += amount
                if (campaign := self.pledge_campaigns.get(commit)) in self.campaigns:
                    self.campaigns[campaign].locked_blocks += amount
            for actor, _, _, _, campaign, amount in self.reservations.values():
                locked[actor] += amount
                if campaign in self.campaigns:
                    self.campaigns[campaign].locked_blocks += amount
            for actor, amount in locked.items():
                self.capital_blocks[actor] += amount
                self.locked_peaks[actor] = max(self.locked_peaks[actor], amount)
            units = self.counts["settled units"] - units_before
            if observed_terms:
                for key, actual in (("contribution", contribution), ("old_fund", old_fund),
                                    ("backlog", self.backlog[h]), ("gross", gross)):
                    if end[key] is not None and end[key] != actual:
                        self.replay_differences[key] += 1
                if state is not None:
                    for key, actual in (("supply", supply), ("base", base), ("billed_units", units)):
                        if end.get(key) is not None and end[key] != actual:
                            self.replay_differences[key] += 1
                for actor, actual in (end["ending_spendable"] or {}).items():
                    if self.balance[actor] != actual:
                        self.replay_differences["ending spendable"] += 1
            if state is not None:
                base = rewards.next_rate(base, units)
        for funded, cap in self.entry_results.values():
            if funded:
                self.counts["funded entry cohort"] += 1
                if cap is None:
                    self.counts["missing entry headroom"] += 1
                else:
                    self.entry_headrooms.append(cap)
                    self.counts["affordable"] += cap >= terms.author_pledge
            else:
                self.counts["other entrants"] += 1
        return self

    def order_stats(self):
        horizon = self.run.meta["last_height"]
        orders = [order for order in self.order_history if order["canceled"] is None]
        waits = [(order["funded"] if order["funded"] is not None else horizon) - order["posted"] for order in orders]
        unpaid = [wait for order, wait in zip(orders, waits, strict=True) if order["funded"] is None]
        funded = [order["funded"] - order["posted"] for order in orders if order["funded"] is not None]
        recovery = self.run.meta.get("recovery_height")
        # Drain the live orders already accumulated when issuance resumes.
        accumulated = [order for order in orders if recovery is not None and order["posted"] < recovery
                       and (order["funded"] is None or order["funded"] >= recovery)]
        drain = (None if recovery is None or any(order["funded"] is None for order in accumulated) else
                 max((order["funded"] - recovery for order in accumulated), default=0))
        start = self.run.meta["first_height"]
        windows = [self.backlog[h] for h in range(start + WINDOW - 1, horizon + 1, WINDOW)]
        # Young unresolved orders have not finished their full observation window.
        return dict(total=len(orders), timely=sum(wait <= WINDOW for wait in funded), oldest=max(unpaid, default=0),
                    unpaid=len(unpaid), drain=drain, windows=windows,
                    wait_upper=percentile([order["funded"] - order["posted"] if order["funded"] is not None
                                           else None for order in orders], 95, 100),
                    canceled=len(self.order_history) - len(orders))


def price_config(scenario):
    rates = scenario.get("cost_rates")
    capital = scenario.get("capital_per_block")
    if rates is None or capital is None or set(rates) != set(COSTS):
        return None, None
    return {name: ratio(value) for name, value in rates.items()}, ratio(capital)


def run_cost(campaigns, rates, capital, multiplier, *, repair=False, winners_only=False):
    total = Fraction()
    wins = 0
    for campaign in campaigns:
        if winners_only and not campaign.wins:
            continue
        cost = campaign.cost(rates, capital, multiplier)
        if cost is None:
            return None
        total += cost - (campaign.ordinary if repair else 0)
        wins += campaign.wins
    return total / wins if wins else None


def minimum_finder_share(samples, cost):
    """First integer share clearing the direct-only screen on this path."""
    if not samples or any(not run for run in samples):
        return None

    def covers(bps):
        rates = [Fraction(sum(mature and rewards.bp(unpaid, bps) + rewards.bp(pledge, bps) >= cost
                              for unpaid, pledge, _, mature in run), len(run)) for run in samples]
        lower, _ = interval(rates, mean)
        return lower >= Fraction(9, 10)

    low, high = RANGES[1]
    if not covers(high):
        return high + 1
    while low < high:
        middle = (low + high) // 2
        if covers(middle):
            high = middle
        else:
            low = middle + 1
    return low


def groups(projections):
    groups = defaultdict(list)
    for projection in projections:
        if projection.run.meta["load"] == "normal":
            groups[projection.run.meta["stratum"]].append(projection)
    return groups


def counts_meet(run_set, predicate, threshold):
    values = [predicate(run) for run in run_set]
    lower, upper = interval(values, mean)
    return lower is not None and lower >= threshold, (lower, upper)


def target_cost(run_set, kind, rates, capital, multiplier, *, winners_only=False):
    campaign_groups = sorted({camp.group for run in run_set for camp in run.campaigns.values()
                              if camp.kind == kind}, key=str)
    costs = {}
    for group in campaign_groups:
        values = [run_cost(campaigns, rates, capital, multiplier, repair=kind == "repair",
                           winners_only=winners_only)
                  for run in run_set
                  if (campaigns := [camp for camp in run.campaigns.values() if camp.kind == kind and camp.group == group])]
        costs[group] = interval(values, p90, unbounded=True)[1]
    return costs


def evaluate(projections, scenario, values, *, class_counts=None):
    rates, capital = price_config(scenario)
    details = {}
    rejected = []
    breakpoints = [set() for _ in DEFAULT]
    required_strata = scenario.get("required_strata", [])
    grouped = groups(projections)
    if not required_strata or set(required_strata) - grouped.keys():
        rejected.append("missing normal-load strata")
    if rates is None:
        rejected.append("cost conversion pending")
    if scenario.get("accepted_targets") is not True:
        rejected.append("measurement targets pending")
    classes = Counter(row["cost_class"] for run in projections for rows in run.run.attempts.values() for row in rows
                      if isinstance(row["costs"], dict) and all(name in row["costs"] for name in COSTS))
    required_cost_classes = scenario.get("required_cost_classes", [])
    denominator = classes if class_counts is None else class_counts
    if not required_cost_classes or any(denominator[name] < 30 for name in required_cost_classes):
        rejected.append("fewer than 30 measured attempts in a required cost class")
    details["measured attempts"] = classes
    checks = ("drought", "independent_control", "producer_retention", "collateral")
    if not projections or any(any(run.run.meta.get("independent_checks", {}).get(name) is not True
                                  for name in checks) for run in projections):
        rejected.append("independent operating checks pending or failed")

    for name, run_set in sorted(grouped.items()):
        limits = {}
        details[name] = limits
        if scenario["provenance"] == "network" and any(not run.rates_recomputed for run in run_set):
            rejected.append(f"{name}: monetary and fee checkpoints pending")
        if any(run.replay_differences for run in run_set):
            rejected.append(f"{name}: recorded settlement differs from replay")
            limits["settlement differences"] = [dict(run.replay_differences) for run in run_set]
        if any(not run.fees_complete or any(run.counts[key] for key in
               ("missing entry headroom", "missing reporter headroom", "missing verdict",
                "missing enrollment inputs", "missing campaign")) for run in run_set):
            rejected.append(f"{name}: incomplete money, fee or campaign inputs")
        order_stats = [run.order_stats() for run in run_set]
        for label, metric, threshold in (
            ("entry affordability", lambda run: fraction(run.counts["affordable"], run.counts["funded entry cohort"]),
             Fraction(9, 10)),
            ("timely openings", lambda run: fraction(run.counts["timely opens"], run.counts["timely attempts"]),
             Fraction(9, 10)),
            ("timely funding", lambda run: fraction(run.order_stats()["timely"], run.order_stats()["total"]),
             Fraction(95, 100)),
        ):
            passed, limits[label] = counts_meet(run_set, metric, threshold)
            if not passed:
                rejected.append(f"{name}: {label}")
        sustained = [stat for run, stat in zip(run_set, order_stats, strict=True)
                     if run.run.meta.get("sustained_arrivals")]
        if not sustained or any(len(stat["windows"]) < 3 or any(a < c for a, c in
                                zip(stat["windows"], stat["windows"][2:])) for stat in sustained):
            rejected.append(f"{name}: sustained backlog")
        recoveries = [stat["drain"] for run, stat in zip(run_set, order_stats, strict=True)
                      if run.run.meta.get("recovery_height") is not None]
        limits["recovery blocks"] = interval(recoveries, max)
        if not recoveries or None in recoveries or max(recoveries) > 4032:
            rejected.append(f"{name}: recovery drain")
        limits["funding wait upper bound"] = interval([stat["wait_upper"] for stat in order_stats], mean)
        for label, attr, index in (("entry headroom", "entry_headrooms", 4),
                                   ("reporter headroom", "reporter_headrooms", 5)):
            headrooms = [value for run in run_set for value in getattr(run, attr)]
            cap = percentile(headrooms, 1, 10)
            limits[label] = cap
            if cap is None or values[index] > cap:
                rejected.append(f"{name}: {label}")
            if cap is not None:
                breakpoints[index].add(cap)
        stress_sample = [p90(run.stress) for run in run_set]
        stress = interval(stress_sample, p90, unbounded=True)[1]
        limits["losing report stress"] = stress
        if stress is None or values[5] < stress:
            rejected.append(f"{name}: losing report stress")
        if stress is not None:
            breakpoints[5].add(stress)

        early_targets = []
        for multiplier in (0, 1, 2):
            costs = limits[f"cost factor {multiplier}"] = {}
            report = target_cost(run_set, "report", rates, capital, multiplier)
            repair = target_cost(run_set, "repair", rates, capital, multiplier)
            winners = target_cost(run_set, "report", rates, capital, multiplier, winners_only=True)
            costs["report cost per first win"] = report
            costs["winning filers' own cost per first win"] = winners
            costs["repair cost per clearing"] = repair
            for cohort in ("early", "late", "no_pledge"):
                targets = [cost for group, cost in report.items() if group[0] == cohort]
                if not targets or None in targets:
                    rejected.append(f"{name}: {cohort} report cost at factor {multiplier}")
                    continue
                target = max(0, ceil(max(targets)))
                if cohort == "late":
                    breakpoints[2].add(target)
                    if values[2] < target:
                        rejected.append(f"{name}: late floor at factor {multiplier}")
                else:
                    if cohort == "early":
                        early_targets.append(target)
                    passed, lower = counts_meet(
                        run_set, lambda run: fraction(sum(mature and direct >= target
                                                          for _, _, direct, mature in run.early[cohort]),
                                                      len(run.early[cohort])), Fraction(9, 10))
                    costs[f"{cohort} spendable direct coverage"] = lower
                    if cohort == "early" and not passed:
                        rejected.append(f"{name}: early direct coverage at factor {multiplier}")
                    for run in run_set:
                        for unpaid, pledge, _, _ in run.early[cohort]:
                            remainder = max(0, target - rewards.bp(unpaid, values[1]))
                            if remainder:
                                breakpoints[4].add((remainder * 10000 + values[1] - 1) // values[1])
            for mode in ("ordinary", "standalone"):
                target = repair.get((mode,))
                if target is None:
                    rejected.append(f"{name}: {mode} repair cost at factor {multiplier}")
                else:
                    breakpoints[3].add(max(0, ceil(target)))
                    if values[3] < target:
                        rejected.append(f"{name}: {mode} repair floor at factor {multiplier}")
            for kind, group_names in (("report", ("early", "late", "no_pledge")),
                                      ("repair", ("ordinary", "standalone"))):
                for group_name in group_names:
                    nets = []
                    for run in run_set:
                        selected = [camp for camp in run.campaigns.values()
                                    if camp.kind == kind and camp.group[0] == group_name]
                        amounts = [camp.cost(rates, capital, multiplier) for camp in selected]
                        nets.append(None if not selected or None in amounts else
                                    sum(camp.receipts + camp.ordinary - cost
                                        for camp, cost in zip(selected, amounts, strict=True)))
                    band = costs[f"{group_name} net"] = interval(nets, mean)
                    if band[0] is None or band[0] < 0:
                        rejected.append(f"{name}: {group_name} net at factor {multiplier}")

        if early_targets:
            limits["direct share screen"] = minimum_finder_share([run.early["early"] for run in run_set],
                                                               max(early_targets))
        for phase in ("immediate", "delayed", "repeated"):
            worst = [max(run.incentives[phase], default=None) for run in run_set]
            limits[f"{phase} incentive"] = interval(worst, max)
            bound = 0 if phase == "immediate" else scenario.get(f"{phase}_gain_limit")
            if bound is None or None in worst or max(worst) > bound:
                rejected.append(f"{name}: {phase} incentive")

    for projection in projections:
        if projection.run.meta["load"] == "normal":
            continue
        stats = projection.order_stats()
        counts = projection.counts
        metrics = {
            "entry affordability": fraction(counts["affordable"], counts["funded entry cohort"]),
            "timely openings": fraction(counts["timely opens"], counts["timely attempts"]),
            "timely funding": fraction(stats["timely"], stats["total"]),
        }
        missed = [name for name, threshold in zip(metrics, (Fraction(9, 10), Fraction(9, 10), Fraction(95, 100)))
                  if metrics[name] is None or metrics[name] < threshold]
        if stats["drain"] is None or stats["drain"] > 4032:
            missed.append("recovery drain")
        if stats["unpaid"] and not any(end["gross"] for end in projection.run.heights):
            missed.append("unpaid through an issuance drought")
        details[f"stress {projection.run.meta['run']}"] = stats | dict(counts) | metrics | {"missed or pending": missed}
    return sorted(set(rejected)), details, breakpoints


def inward(index, amount):
    low, high = RANGES[index]
    return min(high, max(low, amount))


def preference(values):
    return tuple(values[index] for index in ORDER)


def intervals(values):
    """Compress observed adjacent integers, preserving all gaps."""
    spans = []
    for _, group in groupby(enumerate(sorted(set(values))), key=lambda item: item[1] - item[0]):
        sequence = [value for _, value in group]
        spans.append((sequence[0], sequence[-1]))
    return spans


def nondominated(values):
    frontier = []
    for candidate in sorted(values, key=preference):
        if not any(all(a <= b for a, b in zip(previous, candidate, strict=True)) for previous in frontier):
            frontier.append(candidate)
    return frontier


class Sweep:
    def __init__(self, scenario, runs):
        self.scenario = scenario
        self.runs = runs
        self.rows = {}
        self.breaks = [set() for _ in DEFAULT]
        self.training = [run for run in runs if run.meta["seed"] < 15]
        self.available = {tuple(run.meta["terms"]) for run in self.training}
        self.baseline = [run for run in self.training if tuple(run.meta["terms"]) == DEFAULT]
        if not self.baseline and self.training:
            terms = self.training[0].meta["terms"]
            self.baseline = [run for run in self.training if run.meta["terms"] == terms]
        self._baseline = {}

    def test(self, values):
        if values in self.rows and self.rows[values][2].get("queue replay") != "pending":
            return self.rows[values]
        if not legal(values):
            row = (False, ["hard money limits or joint pledge inequality"], {})
        else:
            terms = ModelTerms(*values)
            training = self.baseline
            if values in self.available:
                training = [run for run in self.training if tuple(run.meta["terms"]) == values]
            projections = [Projection(run).run_replay(terms) for run in training]
            rejected, limits, extra = evaluate(projections, self.scenario, values,
                                               class_counts=self.class_counts(values))
            for known, new in zip(self.breaks, extra, strict=True):
                known.update(new)
            if values not in self.available:
                rejected.append("counterfactual fees, demand and incentive pairs require confirmation")
            else:
                limits["paired changes"] = self.paired_changes(projections)
            row = (True, rejected, limits)
        self.rows[values] = row
        return row

    @lru_cache(maxsize=256)
    def class_counts(self, values):
        copies = set()
        counts = Counter()
        for run in self.runs:
            if tuple(run.meta["terms"]) != values:
                continue
            identity = (run.meta["genesis"], run.meta["branch"], run.meta["seed"], run.meta["scenario"])
            if identity in copies:
                continue
            copies.add(identity)
            counts.update(row["cost_class"] for rows in run.attempts.values() for row in rows
                          if isinstance(row["costs"], dict) and all(name in row["costs"] for name in COSTS))
        return counts or None

    def paired_changes(self, projections):
        if not self._baseline:
            for run in self.baseline:
                meta = run.meta
                key = meta["seed"], meta["profile"], meta["scenario"]
                if key in self._baseline:
                    # Multiple copies of a schedule do not create an
                    # independent paired observation.
                    continue
                self._baseline[key] = Projection(run).run_replay(ModelTerms(*meta["terms"]))
        changes = defaultdict(list)
        paired = set()
        for projection in projections:
            meta = projection.run.meta
            key = meta["seed"], meta["profile"], meta["scenario"]
            baseline = self._baseline.get(key)
            if baseline is None or key in paired or baseline.run is projection.run:
                continue
            paired.add(key)
            old, new = baseline.order_stats(), projection.order_stats()
            for name, difference in (
                ("levy", projection.levy - baseline.levy),
                ("timely openings", projection.counts["timely opens"] - baseline.counts["timely opens"]),
                ("unpaid orders", new["unpaid"] - old["unpaid"]),
                ("settled fees", sum(projection.fees.values()) - sum(baseline.fees.values())),
            ):
                changes[name].append(difference)
        return {name: dict(pairs=len(values), interval=interval(values, mean)) for name, values in changes.items()}

    def axis(self, anchor, index, marks):
        passing = []
        best = anchor
        if anchor not in self.rows:
            self.test(anchor)
        screens = [stratum.get("direct share screen") for stratum in self.rows[anchor][2].values()
                   if isinstance(stratum, dict) and stratum.get("direct share screen") is not None]
        screen = max(screens, default=RANGES[1][0])
        for value in sorted(marks):
            candidate = anchor[:index] + (value,) + anchor[index + 1:]
            # Keep endpoint and neighboring tests even when the path's
            # direct-only screen fails. A new measured tuple supersedes a
            # screen from a different funding or participation path.
            if (index == 1 and value < screen - 1 and value not in RANGES[1] and value != DEFAULT[1]
                    and candidate not in self.available and candidate not in self.rows and legal(candidate)):
                self.rows[candidate] = (True, ["direct coverage pending on a new path"],
                                        {"direct share screen": screen, "queue replay": "pending"})
                continue
            self.test(candidate)
            if self.rank(candidate) < self.rank(best):
                best = candidate
            valid, failed, _ = self.rows[candidate]
            if valid and not [reason for reason in failed if reason !=
                              "counterfactual fees, demand and incentive pairs require confirmation"]:
                passing.append(candidate)
        return best, passing

    def rank(self, values):
        valid, failed, _ = self.rows[values]
        pending = "counterfactual fees, demand and incentive pairs require confirmation"
        return (not valid, sum(reason != pending for reason in failed), preference(values))

    def conditional_floor(self, anchor):
        _, _, limits = self.rows[anchor]
        floors = [RANGES[2][0], RANGES[3][0], RANGES[5][0]]
        for name in self.scenario.get("required_strata", []):
            evidence = limits.get(name, {})
            stress = evidence.get("losing report stress")
            if stress is not None:
                floors[2] = max(floors[2], ceil(stress))
            for factor in (0, 1, 2):
                costs = evidence.get(f"cost factor {factor}", {})
                for group, value in costs.get("report cost per first win", {}).items():
                    if group[0] == "late" and value is not None:
                        floors[0] = max(floors[0], ceil(value))
                for value in costs.get("repair cost per clearing", {}).values():
                    if value is not None:
                        floors[1] = max(floors[1], ceil(value))
        f, b, _, _, d, _ = anchor
        m, repair, p = (inward(index, floor) for index, floor in zip((2, 3, 5), floors, strict=True))
        d = inward(4, max(d, m + repair + 1, repair * 10000 // (10000 - b) + 1))
        return f, b, m, repair, d, p

    def run(self):
        for values in dict.fromkeys((DEFAULT, *sorted(self.available),
                                     *(tuple(run.meta["terms"]) for run in self.runs))):
            self.test(values)
        if not self.training:
            return
        low = tuple(pair[0] for pair in RANGES)
        high = tuple(pair[1] for pair in RANGES)
        self.test(low)
        self.test(high)
        anchors = [DEFAULT, low, high]
        for index in ORDER:
            for endpoint in RANGES[index]:
                anchors.append(DEFAULT[:index] + (endpoint,) + DEFAULT[index + 1:])
        classes = self.scenario.get("required_cost_classes", [])
        attempts = self.class_counts(tuple(self.baseline[0].meta["terms"])) or Counter()
        complete = (price_config(self.scenario)[0] is not None and self.scenario.get("accepted_targets") is True
                    and bool(self.scenario.get("required_strata")) and bool(classes)
                    and all(attempts[name] >= 30 for name in classes))
        visited = set()
        while anchors:
            anchor = anchors.pop(0)
            if anchor in visited:
                continue
            visited.add(anchor)
            self.test(anchor)
            joint = self.conditional_floor(anchor)
            self.test(joint)
            choices = [anchor, joint]
            for index in ORDER:
                lo, hi = RANGES[index]
                if index in (0, 1):
                    marks = range(lo, hi + 1) if complete and legal(anchor) else (lo, hi, DEFAULT[index])
                else:
                    _, b, m, repair, pledge, _ = anchor
                    # D - floor(D*B/10000) > R is equivalent to
                    # D*(10000-B) > 10000*R.
                    boundary = {2: pledge - repair - 1, 3: pledge - max(m, rewards.bp(pledge, b)) - 1,
                                4: max(m + repair + 1, (repair * 10000) // (10000 - b) + 1),
                                5: hi}[index]
                    breaks = self.breaks[index] | {boundary, lo, hi, DEFAULT[index], anchor[index]}
                    marks = set(range(lo, hi + 1, 100000)) if complete else set()
                    marks.update(inward(index, point + delta) for point in breaks for delta in (-1, 0, 1))
                best, matches = self.axis(anchor, index, marks)
                choices.append(best)
                if matches:
                    choices.append(min(matches, key=preference))
            best = min(choices, key=self.rank)
            if self.rank(best) < self.rank(anchor) and best not in visited:
                anchors.append(best)
            # If frozen inputs are incomplete, sample the bounds and report
            # pending instead of running the full expensive search.
            if not complete:
                break
        empirical = [values for values, (valid, failed, _) in self.rows.items() if valid and not failed]
        for values in nondominated(empirical):
            for index in ORDER:
                self.axis(values, index, {inward(index, values[index] + delta) for delta in (-1, 1)})

    def confirmed(self):
        candidates = sorted((values for values, (valid, failed, _) in self.rows.items() if valid and not failed),
                            key=preference)
        passed = []
        for values in candidates:
            training = [run for run in self.training if tuple(run.meta["terms"]) == values]
            confirmation = [run for run in self.runs if run.meta["seed"] >= 15 and tuple(run.meta["terms"]) == values]
            genesis = {run.meta["genesis"] for run in training}
            operators = {operator for run in confirmation for operator in run.meta.get("operators", ())}
            scenarios = {(run.meta["scenario"], run.meta["stratum"]) for run in training}
            held_out = (confirmation and {run.meta["seed"] for run in confirmation} == set(range(15, 20))
                        and {run.meta["seed"] for run in training} == set(range(15))
                        and operators
                        and all(run.meta["genesis"] not in genesis
                                and (run.meta.get("pair"), run.meta["stratum"]) in scenarios
                                for run in confirmation))
            if not held_out:
                self.rows[values][1].append("held-out disposable-genesis runs pending")
                continue
            projected = [Projection(run).run_replay(ModelTerms(*values)) for run in confirmation]
            rejected, limits, _ = evaluate(projected, self.scenario, values,
                                            class_counts=self.class_counts(values))
            self.rows[values][2]["confirmation"] = limits
            if rejected:
                self.rows[values][1].extend(f"confirmation: {reason}" for reason in rejected)
                continue
            if self.scenario["provenance"] == "network":
                passed.append(values)
        return min(passed, key=preference) if passed else None


def serializable(value):
    if isinstance(value, Fraction):
        return str(value)
    if isinstance(value, dict):
        return {str(key): serializable(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [serializable(item) for item in value]
    return value


def json_cell(value):
    return json.dumps(serializable(value), sort_keys=True, separators=(",", ":"))


def money(value, index=2):
    if value is None:
        return "pending"
    if index < 2:
        return f"{value // 100}.{value % 100:02d}%"
    sign = "-" if value < 0 else ""
    whole, units = divmod(abs(value), COIN)
    return f"{sign}{whole}.{units:08d} coins"


def percent(value):
    return money(10000 * value.numerator // value.denominator, 0) if value is not None else "pending"


def block_count(value):
    return f"{value} blocks" if value is not None else "pending"


def format_spans(spans, index):
    return ", ".join(money(lo, index) if lo == hi else f"{money(lo, index)} to {money(hi, index)}"
                     for lo, hi in spans) or "pending"


def write_csv(path, columns, rows):
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, columns)
        writer.writeheader()
        writer.writerows(rows)


def reporting_rows(scenario, runs, source, selected=None):
    columns = ["provenance", "source_provenance", "type", "source", *KEY, "height", "sequence", "kind", "status",
               "role_group", "attempts", "measures"]
    rows = []
    for run in runs:
        inputs = [(end, "height") for end in run.heights]
        inputs.extend((row, "attempt") for height in sorted(run.attempts) for row in run.attempts[height])
        for row, type_ in inputs:
            tags = {name: row[name] for name in (*KEY, "height", "sequence", "kind", "status", "role_group")
                    if name in row}
            measures = {name: value for name, value in row.items() if name not in tags}
            if type_ == "attempt":
                charged = fee(row)
                measures["settled_fee"] = charged if not included(row) or all(
                    key in row for key in ("tip", "fee_burn")) else None
                if row["kind"] in ("report_commit", "report_open", "traffic") and "unit_limit" in row:
                    actual = row.get("inclusion_height", row["height"]) if included(row) else row["height"]
                    base = run.heights[actual - run.meta["first_height"]]["base"]
                    measures["required_fee_reserve"] = fee_reserve(base, row["unit_limit"], row.get("tip", 0))
            measures["terms"] = run.meta["terms"]
            rows.append(dict(provenance=scenario["provenance"], source=source, type=type_,
                             measures=json_cell(measures), **tags))
        rates, capital = price_config(scenario)
        for values in dict.fromkeys((tuple(run.meta["terms"]), selected)):
            if values is None:
                continue
            replay = Projection(run).run_replay(ModelTerms(*values))
            totals = {}
            for role, distribution in replay.distribution.items():
                total = sum(distribution.values())
                totals[role] = dict(top=fraction(max(distribution.values(), default=0), total),
                                    squared_shares=fraction(sum(n * n for n in distribution.values()), total ** 2))
            campaign_rows = []
            for id_, campaign in sorted(replay.campaigns.items()):
                costs = [campaign.cost(rates, capital, multiplier) for multiplier in (0, 1, 2)]
                campaign_rows.append(dict(campaign=id_, kind=campaign.kind, group=campaign.group, fees=campaign.fees,
                                          lost=campaign.lost, locked_unit_blocks=campaign.locked_blocks,
                                          costs=costs, receipts=campaign.receipts, first_wins=campaign.wins,
                                          ordinary=campaign.ordinary, resources=campaign.costs,
                                          available_for_resources=campaign.receipts + campaign.ordinary
                                          - campaign.fees - campaign.lost,
                                          net=[None if cost is None else campaign.receipts + campaign.ordinary - cost
                                               for cost in costs],
                                          break_even=fraction(campaign.fees + campaign.lost, campaign.wins)))
            measure = dict(terms=values, order_service=replay.order_stats(), orders=replay.order_history,
                           end_height=run.meta["last_height"], end_fund=replay.fund, movement=replay.counts,
                           levy=replay.levy, concentration=totals, capital_unit_blocks=replay.capital_blocks,
                           maximum_simultaneous_locks=replay.locked_peaks, replay_differences=replay.replay_differences,
                           ending_spendable=replay.balance, fees=replay.fees, deposit_loss=replay.deposit_loss,
                           actual_start=replay.entry_starts, first_affordable=replay.first_affordable,
                           retained_by_role=dict(Counter({role: sum(
                               replay.balance[actor] - run.meta.get("initial_balances", {}).get(actor, 0)
                               for actor in replay.balance if replay.controllers.get(actor, actor) == role)
                               for role in set(replay.controllers.values())})), campaigns=campaign_rows)
            rows.append(dict(provenance="projection", source_provenance=scenario["provenance"], source=source, type="run",
                             attempts=sum(map(len, run.attempts.values())), measures=json_cell(measure),
                             **{name: run.meta[name] for name in KEY}))
    return columns, rows


CHOICES = (
    ("Share of each improvement set aside", "Money for reports and repairs", "Authors give up {value} per improvement on average"),
    ("Finder share of money taken back", "A reward for finding a fault promptly", "{value} paid directly from money taken back"),
    ("Minimum total reward for a first report", "A reason to report after pay is released", "{value} queued for first reports"),
    ("Payment for the first successful fix", "Covers useful repair work", "{value} per incident. The first and last installments follow funding by 2017 and 28315 blocks"),
    ("Author’s refundable pledge", "Money remains at risk during review", "{value} taken from pledges on proof"),
    ("Reporter’s refundable deposit", "Makes failed and abandoned reports costly", "{value} of principal per successful reservation"),
)


def summary(sweep, selected):
    scenario, runs = sweep.scenario, sweep.runs
    synthetic = scenario["provenance"] == "synthetic"
    decision = "choose these six together" if selected else "hold, no supported choice"
    trials = len(runs)
    operators = len({op for run in runs for op in run.meta.get("operators", [])})
    lines = ["# Founding money choices", "", f"**Decision needed** — {decision}.",
             f"{trials} {'trial' if trials == 1 else 'trials'}. "
             f"{operators} independent {'participant' if operators == 1 else 'participants'}. "
             f"Decision date {scenario.get('decision_date', 'pending')}. "
             "One coin is 100000000 units. The six terms are fixed when the network starts."]
    if synthetic:
        lines.append("Synthetic trace for tooling checks only.")
    rates, capital = price_config(scenario)
    lines.append("Cost assumptions and uncertainty pending." if rates is None else
                 f"Costs use declared zero, central and doubled rates. Capital costs {capital} units per unit per block. "
                 "The attached results give paired 95% limits from whole-run resampling.")
    valid = [values for values, (legal_, rejected, _) in sweep.rows.items() if legal_ and not rejected]
    if selected:
        observed = [Projection(run).run_replay(ModelTerms(*selected)) for run in runs
                    if run.meta["seed"] >= 15 and tuple(run.meta["terms"]) == selected]
        gains = sum(sum(end["gross"] > 0 for end in projection.run.heights) for projection in observed)
        cost_values = (sum(run.levy for run in observed) // max(1, gains),
                       sum(run.counts["direct"] for run in observed),
                       sum(order["amount"] for run in observed for order in run.order_history if order["kind"] == "finder"),
                       selected[3], sum(run.counts["pledge taken"] for run in observed), selected[5])
        entry_waits = [start - run.run.meta["first_height"] for run in observed for start in run.entry_starts.values()]
        entry_cohort = sum(run.counts["funded entry cohort"] for run in observed)
        priced_out = fraction(entry_cohort - sum(run.counts["affordable"] for run in observed), entry_cohort)
        reporter_offers = sum(run.counts["reporter deposits offered"] for run in observed)
        reporter_priced_out = fraction(reporter_offers - sum(run.counts["reporter deposits held"] for run in observed),
                                       reporter_offers)
        paid_finder = [camp for run in observed for camp in run.campaigns.values() if camp.group[0] == "late"
                       and camp.kind == "report"]
        net_finder = sum(camp.receipts - camp.fees - camp.lost for camp in paid_finder) if paid_finder else None
        finder_waits = [order["funded"] - order["posted"] + rewards.MATURITY for run in observed
                        for order in run.order_history if order["kind"] == "finder" and order["funded"] is not None]
        extras = ("", "", f". {block_count(p90(finder_waits))} to spend at the 90th percentile. "
                  f"{money(net_finder)} net after fees and lost principal across late campaigns",
                  "", f". {percent(priced_out)} priced out. {block_count(p90(entry_waits))} to start at the 90th percentile",
                  f". {percent(reporter_priced_out)} priced out. "
                  f"{money(sum(run.counts['principal burned'] for run in observed))} principal burned")

    else:
        observed = []
        cost_values = (None,) * 6
    lines.extend(["", "| Choice | Proposed and tested range with the other five held fixed | What it protects | What it costs in the measured run |",
                  "|---|---|---|---|"])
    for index, (name, purpose, cost) in enumerate(CHOICES):
        bounds = format_spans([RANGES[index]], index)
        passing = [values[index] for values in valid if selected and all(values[i] == selected[i]
                   for i in range(len(DEFAULT)) if i != index)]
        proposed = f"{money(selected[index], index)}. Tested passing {format_spans(intervals(passing), index)}." if selected else "Pending."
        measured = cost.format(value=money(cost_values[index])) + extras[index] + "." if selected else "Pending."
        lines.append(f"| {name} | {proposed} Hard limits {bounds}. | {purpose} | {measured} |")
    lines.extend(["", "**What could still go wrong** — A prolonged halt in improvements can leave payments waiting forever."])
    if observed:
        stats = [projection.order_stats() for projection in observed]
        oldest = max(stat["oldest"] for stat in stats)
        unpaid = sum(stat["unpaid"] for stat in stats)
        recovery = max((stat["drain"] for stat in stats if stat["drain"] is not None), default=None)
        missed = sum(run.counts["timely attempts"] - run.counts["timely opens"] for run in observed)
        delayed = max((gain for run in observed for gain in run.incentives["delayed"]), default=None)
        repeated = max((gain for run in observed for gain in run.incentives["repeated"]), default=None)
        control = max((fraction(max(values.values()), sum(values.values())) for run in observed
                       for values in run.distribution.values() if sum(values.values())), default=None)
        lines.append(f"Oldest unpaid order {oldest} blocks, {unpaid} still unpaid, recovery "
                     f"{recovery if recovery is not None else 'pending'} blocks. {missed} timely attempts missed. "
                     f"Largest control share {percent(control)}. Largest measured delayed gain {money(delayed)} "
                     f"and repeated gain {money(repeated)}. The attached ledger gives cost sensitivity.")
    else:
        lines.append("Oldest unpaid order, backlog, recovery, concentration, missed deadlines, delayed gains and cost sensitivity pending.")
        reasons = sweep.rows.get(DEFAULT, (True, [], {}))[1]
        if reasons:
            lines.append("Limiting observations at the starting terms. " + ". ".join(reasons[:6]) + ". "
                         "The attached ledger gives all conditions and limits.")
    replayed = sum(valid and limits.get("queue replay") != "pending" for valid, _, limits in sweep.rows.values())
    lines.extend(["", f"{len(sweep.rows)} tuples screened and {replayed} replayed. Untested gaps remain. "
                  "Passing choices are ordered by smaller improvement levy, author pledge, reporter principal, "
                  "finder minimum, repair payment and finder share, in that order."])
    if selected:
        alternatives = [values for values in nondominated(valid) if values != selected]
        if alternatives:
            lines.append(f"{len(alternatives)} alternative joint passes are listed in the attached ledger.")
    return "\n".join(lines) + "\n"


def analyze(network, output):
    scenario, runs = load(network)
    source = hashlib.sha256()
    for name in ("scenario.json", "heights.jsonl", "attempts.jsonl"):
        with (network / name).open("rb") as stream:
            source.update(hashlib.file_digest(stream, "sha256").digest())
    source_id = source.hexdigest()
    sweep = Sweep(scenario, runs)
    sweep.run()
    selected = sweep.confirmed()
    output.mkdir(parents=True, exist_ok=True)
    columns, rows = reporting_rows(scenario, runs, source_id, selected)
    write_csv(output / "observations.csv", columns, rows)
    columns = [*rewards.SAFETY_RANGES, "legal_pass", "empirical_pass", "selected",
               "provenance", "evidence", "source", "confidence_limits", "rejected_conditions"]
    write_csv(output / "candidates.csv", columns, (
        dict(zip(rewards.SAFETY_RANGES, values, strict=True), legal_pass=legal_,
             empirical_pass=False if rejected else ("synthetic" if scenario["provenance"] == "synthetic" else True),
             selected=values == selected, provenance=scenario["provenance"], source=source_id,
             evidence=("outside hard limits" if not legal_ else
                       "direct coverage screen" if limits.get("queue replay") == "pending" else
                       "same terms, replayed from trace" if values in sweep.available else "projected terms"),
             confidence_limits=json_cell(limits), rejected_conditions=json_cell(rejected))
        for values, (legal_, rejected, limits) in sorted(sweep.rows.items(), key=lambda item: preference(item[0]))
    ))
    (output / "summary.md").write_text(summary(sweep, selected), encoding="utf-8")
    return selected


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("network", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    analyze(args.network, args.output)


if __name__ == "__main__":
    main()
