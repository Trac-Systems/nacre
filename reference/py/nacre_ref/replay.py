"""Block evaluation for the tiny profile. Return only fully checked children."""
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass, replace
from functools import wraps
from heapq import heappop, heappush
from io import BytesIO
from itertools import groupby
from secrets import randbits
from sys import getsizeof
from threading import RLock
from time import monotonic
from types import MappingProxyType
from weakref import finalize

from . import (admission, bounties, capacity, grants, history, market, node_sibling, parameters, rewards, safety,
               transactions, trials, upgrade)
from .catalog import QUOTAS, tokens
from .consensus import (BONDED_HEADER_BYTES, HEADER_BYTES, SAFETY_ROWS, Body, BUDGET, Header, Improvement, MILLIS, NET, Pending, Rejection,
                        SafetyBlockPins, SafetyBody, SafetyHeader, TestBlockPins, TestHeader, Transition,
                        V6, V7, V8, delay, difficulty, item_total, median, puzzle_values, target)
from .families.api import InvalidCommitment
from .edits import Capacity as EditCapacity, Edit, PRESERVING, RecipeLimits, _remap, check_prediction, prune_gain, repair_minimum
from .exam import (Draw, Policy1Draw, SafetyDraw, Scores, check_history, check_row, encode_row, generated_ids, grade, paired_test,
                   read_checked_row, score_item)
from .history import LandingFact, Release, RosterStatus, advance_releases
from .model import V, Model, PINS, TOKENIZER
from .nbe import (H, MAX_U128, MAX_U64, Reader, SpanReader, V1, V2, Z, blob, list_branch, option,
                  read_list_proof, require, root, u8, u16, u32, u64, varint)
from .network import BlockColumn, Parent, capacity_rules, state
from .node_jobs import JobExecution
from .node_rows import RowLayout, scan_items
from .node_samples import FULL_CHECK, JOURNAL_VERSION, affordable_pairs, sparse_draw
from .node_stats import admit_edit, paired_statistics
from .node_stream import (ACCEPTED_SUFFIX_BYTES, PART_BYTES, IntakeLimits, Package, RetainedReservation,
                          Seekable, Span, STREAM_MEMORY, frame_body, local_reservations, package_root, row_bounds)
from .outcome import BASE_ROWS, CheckedHeight, FrozenPlan, Plan, Price, Registry, Schedule
from .records import safety_test_id
from .scorer import Work, make_scorer, scorer_definition
from .verification import (MAX_ITEMS, ROWS, Comparison, ItemResult, ItemTable, Policy1ItemTable,
                           WIDE_DISPUTE_VERSION, bind_policy1_dispute, check_dispute_bounds, decode_dispute,
                           item_result_id, policy1_dispute_target, preflight_dispute, verify_dispute)

@contextmanager
def _hold_staging(resources, memory):
    from .staging import StagingCapacity

    try:
        with resources.hold(memory=memory):
            yield
    except Pending as error:
        if isinstance(error, StagingCapacity):
            raise
        raise StagingCapacity(str(error)) from error


class _StagedInputs:
    """Verified detached copies and their shared memory debits."""
    def __init__(self, source, *, resources=None, fallback=None):
        self.source = {} if source is None else source
        self.fallback = {} if fallback is None else fallback
        self.resources = resources if resources is not None else local_reservations()
        self.verified = {}
        self.debits = {}

    def prefetch(self):
        """Speculation and execution share verified copies and their debits."""
        return self

    def hold(self, memory):
        return _hold_staging(self.resources, memory)

    def read_authenticated(self, key):
        from .staging import StagingCapacity, authenticated

        if key in self.verified:
            return self.verified[key]
        try:
            raw = self.source.get(key)
            if raw is None:
                raw = self.fallback.get(key)
        except (MemoryError, OSError) as error:
            raise StagingCapacity("local staging input") from error
        if raw is None:
            return None
        if not isinstance(raw, bytes):
            raise Pending("local staging copy")
        with ExitStack() as debit:
            debit.enter_context(self.hold(self.object_memory(key, raw)))
            if authenticated(key, raw):
                # The cache and any checked closure that uses this copy share its debit.
                self.debits[key] = RetainedReservation(debit.pop_all())
                self.verified[key] = raw
                return raw
        return None

    @staticmethod
    def object_memory(key, raw):
        # Include visit/frontier/index entries and decoded object storage. Documents
        # expand packed u32s to Python integers and hold references in two indexes.
        if key[0] == 35:
            # Staging verifies the pinned bytes and scans the notation header.
            # Job execution builds its tokenizer under a separate live debit.
            return 8192 + getsizeof(raw)
        factor = {24: 6, 26: 16}.get(key[0], 5)
        return 1024 + getsizeof(raw) + factor * len(raw)


def trial_rules(book):
    val = book.parameter
    return trials.TrialRules(val(6, "TrialBlocks"), val(6, "RegisterBlocks"), val(5, "ExamDelay"), val(6, "K"))


def admission_rules(book):
    val = book.parameter
    puzzle = puzzle_values(book.settings)
    return admission.AdmissionRules(
        registrations=val(6, "Registrations"), registration_bytes=val(6, "RegistrationBytes"),
        commit_bytes=val(6, "CommitBytes"), reveal_bytes=val(6, "RevealBytes"), authority_bytes=val(6, "AuthorityBytes"),
        key_bytes=val(6, "KeyBytes"), sig_bytes=val(6, "SigBytes"), signed_tx_bytes=val(8, "SignedTxBytes"),
        winners=val(6, "Winners"), maturity=val(7, "Maturity"), free_trial=val(7, "FreeTrial"),
        commit_base=val(7, "CommitBase"), commit_use=val(7, "CommitUse"), commit_structure=val(7, "CommitStructure"),
        stamp_bits=puzzle["StampBits"], structure_bits=val(6, "StructureBits"), free_bits=puzzle["FreeBits"],
        author_pledge=book.safety_terms.author_pledge if book.safety_terms is not None else None)


def liability_rules(book):
    val = book.parameter
    return grants.LiabilityRules(val(7, "BlockPay"), val(7, "ScoreBond"), val(7, "BondFactor"),
                                  val(7, "ReporterNumerator"), val(7, "ReporterDenominator"),
                                  val(6, "Finality"), val(7, "Maturity"), val(6, "UnbondedBudget"),
                                  val(8, "ScoreDeposit"))


@dataclass(frozen=True)
class Activation:
    """Scheduled proposal and staged inputs supplied by 10. None for a non-scoring switch."""
    transition: Transition
    candidate: object = None
    positions: int = 0
    raw: int = 0
    caps: upgrade.Caps = upgrade.Caps()
    catalog: object = None
    split: bytes | None = None
    stage: tuple | None = None
    settings: object = None
    checked: object = None

    def column(self, p):
        if self.transition.outcome == 0:
            return self.checked.column if self.checked is not None else replace(p.column, rules=self.transition.rules)
        return p.column

    def migration_draw(self, p, net):
        base = p.book.exams.base
        seed = H("migration-draw", V1 + net + self.transition.proposal + p.id)
        if p.column.policy == 2:
            return SafetyDraw(seed, base, migration=True)
        if p.column.policy == 1:
            return Policy1Draw.for_migration(net, self.transition.proposal, p.id, base)
        return Draw(seed, base, migration=True)

    def domain(self, p):
        if self.transition.outcome == 3:
            digest = upgrade.rejection_digest(p, self.transition.proposal)
            require(self.split == digest and self.candidate is None, "split digest")
            return p.net[:4]+digest[:4]
        require(self.split is None)
        return p.net

    def comparisons(self, p, net):
        if self.candidate is None:
            require(self.positions == self.raw == 0, "unperformed migration charge")
            return []
        require(self.transition.artifact is not None, "migration artifact")
        return [Comparison(0, self.migration_draw(p, net), p.model, self.candidate)]

    def check(self, p, table, *, passed=None):
        t = self.transition
        model, minimum = p.model, p.minimum
        if self.candidate is not None:
            if passed is None:
                passed = migration_passed(p, table)
            require(t.outcome == int(not passed), "migration verdict")
            if passed:
                model, minimum = self.candidate, min(minimum, self.candidate.size)
        if t.outcome == 0:
            require(self.caps.admits(p.base, p.target), "successor bounds")
            if self.candidate is None:
                panel, service = capacity.layout_prices(model.profile)
                capacity.check_forward(panel, service, parent_service(p), prices(p).block,
                                       shortest_field(model.profile), rules=p.controller.rules)
        else:
            require(t.rules == p.rules and self.catalog is None, "failed switch")
        require(t.model == model.id and t.minimum == minimum, "transition baseline")
        return model, minimum


def domain(p, activation):
    """Resolve the selected definition before checking any signature."""
    height = p.height + 1
    planned = next((c for c in p.splits if c.height == height), None)
    if activation and activation.transition.outcome == 3:
        net = activation.domain(p)
        actual = Rejection(height, p.id, activation.transition.proposal, activation.split)
        if planned is None:
            # Standalone vector assembly may supply the next explicit choice.
            # An index only accepts a choice bound before sync.
            require(not p.splits or p.splits[-1].height < height, "wrong-branch")
            return net, p.splits + (actual,)
        require(actual == planned, "wrong-branch")
    else:
        require(planned is None, "scheduled rejection")
        net = activation.domain(p) if activation else p.net
    require(p.net_at(height) == net, "wrong-branch")
    return net, p.splits


def parent_service(p):
    maxima = getattr(p, "maxima", None)
    if maxima is not None:
        return maxima.service.price

    def layouts():
        for h in range(p.height, max(-1, p.height - 16), -1):
            yield capacity.layout_work(p.ancestor(h).model.profile)

    return capacity.historical_service(layouts(), p.height)


def prices(p, effective=None, *, rules=None, terms=None):
    live = p.controller.capacity
    panel, _ = capacity.layout_prices(p.model.profile)
    service = parent_service(p)
    promised = max((b.terms.ceiling for b in p.book.bounties.values()
                    if b.gains is None and b.terms.reveal_by > p.height), default=0)
    effective = effective or live
    rules = rules or p.controller.rules
    maxima = getattr(p, "maxima", None)
    if maxima is not None:
        behavior = capacity.behavior_price(capacity.layout_work(p.model.profile))
        return capacity.coverage_limits(live, effective, panel + 8 * behavior, behavior, service,
                                        maxima.behavior.price, promised, p.book.parameter(6, "RevealBytes"), rules)
    limits = capacity.score_limits(live, effective, panel, service, promised, rules)
    if terms is None or not terms.policy:
        return limits
    price = Price(capacity.layout_work(p.model.profile), panel, service, reveal_bytes=terms.admission.reveal_bytes,
                  score_unit=rules.score_unit, exponent=effective.score)
    work, size = price.panel(terms.schedule())
    slots = price.slots((work, size)) if max(work, size) <= MAX_U128 else 0
    return replace(limits, slots=slots)


@dataclass(frozen=True, kw_only=True)
class FrozenTrial(admission.TrialContext):
    column: BlockColumn
    registry: Registry | None
    plan: Plan | None
    segments: int
    steps: int

    def __post_init__(self):
        require(self.policy == self.column.policy, "trial column")
        if self.policy != 2:
            super().__post_init__()

    def schedule(self):
        if self.policy != 1:
            return Schedule((), BASE_ROWS)
        if self.registry is None or self.plan is None:
            raise Pending("missing frozen trial schedule")
        return self.plan.schedule(self.registry)

    def draw(self, seed, view):
        require(view.base == self.pool, "trial View base")
        if self.policy == 2:
            return SafetyDraw(seed, view)
        if self.policy == 1:
            return Policy1Draw.from_view(seed, view, FrozenPlan(self.registry, self.plan))
        return Draw(seed, view)

    def draw_id(self, draw):
        return draw.id


def trial_context(p, start, snapshot=None, *, trial=None):
    require(p.last_transition < start <= p.height + 1, "inactive trial start")
    require(snapshot is None or start == p.height + 1, "registration snapshot height")
    if snapshot is None:
        origin = p.ancestor(start)
        if origin.opened_trial is not None:
            require(origin.opened_trial.trial.a == start, "stored trial start")
            return origin.opened_trial
        snapshot = origin.admission
        if snapshot is None:
            raise Pending("missing registration snapshot")
    anchor = p.ancestor(start - 1)
    if trial is None:
        trial = trials.open_trial(start, anchor.reset, trial_rules(anchor.book),
                                  maturity=anchor.book.parameter(7, "Maturity"))
    if getattr(anchor, "release_index", None) is not None:
        require(trial.b <= MAX_U64 - max(28315, anchor.book.parameter(7, "Maturity")), "trial headroom")
    puzzle = puzzle_values(anchor.book.settings)
    column = anchor.column
    return FrozenTrial(trial, anchor.net, anchor.id, anchor.rules, anchor.book.exams.base.id,
                       anchor.controller.capacity, snapshot, admission_rules(anchor.book), policy=column.policy,
                       capacity_rules=anchor.controller.rules, column=column,
                       registry=getattr(anchor.book.exams.base, "registry", None), plan=anchor.outcome_plan(),
                       segments=puzzle["Segments"], steps=puzzle["Steps"])


def landing(p):
    start = trials.landing_start(p.height + 1, p.last_transition, trial_rules(p.book))
    if start is None:
        return None
    terms = trial_context(p, start)
    require(terms.trial.b == p.height + 1, "improvement height")
    return terms


def context(p, trial):
    """Assemble a checked delay and Draw for the sole landing trial."""
    terms = trial_context(p, trial.a)
    require(trial == terms.trial and p.height + 1 == trial.b, "improvement height")
    require(p.height >= trial.f - 1, "draw burial")
    view = p.ancestor(trial.s).book.exams.view(trial)
    puzzle = {"Segments": terms.segments, "Steps": terms.steps}
    start, ends, seed_input = delay(trial.s, p.ids[trial.s], terms.net, puzzle)
    return view, terms.draw(H("seed", seed_input), view), (start, tuple(ends), seed_input)


def check_landing_draw(p, terms, claim, ends):
    trial = terms.trial
    require(p.last_transition < trial.a and p.height + 1 == trial.b, "improvement height")
    require(p.net == terms.net, "trial Net")
    require(p.ids[trial.anchor_height] == terms.anchor, "trial draw ancestry")
    require(p.height >= trial.f - 1, "draw burial")
    draw_block = p.ids[trial.s]
    require((claim.anchor, claim.start, claim.trial, claim.draw_height, claim.draw_block)
            == (terms.anchor, trial.a, trial.j, trial.s, draw_block), "trial draw ancestry")
    view = p.ancestor(trial.s).book.exams.view(trial)
    require(claim.view == view.id, "seed or view")
    seed = trials.check_delay(terms.net, trial.s, draw_block, ends, segments=terms.segments, steps=terms.steps)
    require(claim.seed == seed, "seed or view")
    draw = terms.draw(seed, view)
    require(claim.draw == terms.draw_id(draw), "changed draw")
    return draw


def shortest_field(profile):
    return min(t.length(t.count - 1) * 4 for t in profile.tensors(routed=False)
               if len(t.shape) == 1 and ".mlp.gate." not in t.name)


def growing_prefix_check(p, effective, score, terms):
    service = parent_service(p)
    rules = p.controller.rules
    schedule = terms.schedule() if terms is not None and terms.policy == 1 else None
    highest_service = service
    maxima = getattr(p, "maxima", None)
    highest_behavior = maxima.behavior.price if maxima is not None else 0

    def forward(profile):
        nonlocal highest_service, highest_behavior
        panel, child_service = capacity.layout_prices(profile)
        shortest = shortest_field(profile)
        capacity.check_forward(panel, child_service, service, score.regular, shortest,
                               text_bytes=p.book.parameter(4, "TextBytes"), rules=rules)
        if maxima is not None:
            work = capacity.layout_work(profile)
            behavior = capacity.behavior_price(work)
            panel += 8 * behavior
            highest_service = max(highest_service, child_service)
            highest_behavior = max(highest_behavior, work.cold + behavior)
            require(capacity.coverage_keep(panel, behavior, highest_service) <= score.regular, "forward work")
            unit = capacity.Capacity()
            one = capacity.coverage_limits(unit, unit, panel, behavior, highest_service, highest_behavior,
                                           0, p.book.parameter(6, "RevealBytes"), rules)
            require(one.slots and 3 * highest_behavior <= one.block, "post-decay score capacity")
            require(capacity.forward_intake(capacity.edit_limits(unit, rules), shortest,
                                           text_bytes=p.book.parameter(4, "TextBytes")), "post-decay edit intake")
        if schedule is not None:
            price = Price(capacity.layout_work(profile), panel, child_service, reveal_bytes=terms.admission.reveal_bytes,
                          score_unit=rules.score_unit, exponent=effective.score)
            work, size = price.panel(schedule)
            require(capacity.keep(work, max(service, child_service)) <= score.regular, "forward work")
            require(price.slots((work, size)) > 0, "forward representation")

    return forward


def declaration_preflight(declared, anchor, p, effective, *, snapshot=None, terms=None):
    score = prices(p, effective, terms=terms)
    require(score.slots > 0, "slot count")
    if snapshot is not None and (getattr(p, "maxima", None) is not None
                                 or any(change.tag in PRESERVING for change in declared.changes)):
        market.check_historical_service(p, snapshot, p.height + 1, parent_service(p), effective=effective)
    return admission.preflight_declaration(declared, anchor.model.profile, anchor.height,
                                           capacity.edit_limits(effective, p.controller.rules),
                                           growing_prefix_check(p, effective, score, terms))


@dataclass
class Regular:
    pairs: list
    entries: tuple
    model: Model
    usage: admission.Usage
    locks: list
    deliveries: list
    one_unit: bool
    signals: tuple
    mask: int


def one_unit_framing(improvement, terms, entry, row_bytes, rules):
    """Partition canonical improvement and row framing under 06's one-slot allowance."""
    accepted, = improvement.edits
    schedule = terms.schedule()
    if terms.policy == 2:
        low, high = 1552 * 39, 84672
        rows = 1552
    else:
        version = V7 if terms.policy == 1 else V6
        low, high = row_bounds(schedule, version)
        rows = schedule.rows
    overhead = (1 + 6 * 32 + 3 * 8 + len(V1) + len(varint(len(improvement.ends)))
                + 32 * len(improvement.ends) + len(varint(1)) + len(varint(rows)))
    return (len(entry.commit.encode(terms.admission.authority_bytes)) <= terms.admission.commit_bytes
            and len(accepted.opening) <= terms.admission.reveal_bytes
            and overhead <= rules.body_base and low <= row_bytes <= high
            and high + terms.admission.reveal_bytes + ACCEPTED_SUFFIX_BYTES <= PART_BYTES
            and len(accepted.opening) + ACCEPTED_SUFFIX_BYTES + row_bytes <= PART_BYTES)


def regular(p, book, improvement, payloads, terms, *, through=None, full=False, row_bytes=None, resources=None,
            production_storage=None, repair=False):
    """Apply only the selected openings. A filing applies the requested prefix."""
    resources = resources if resources is not None else local_reservations()
    derive = production_storage is not None
    h = p.height + 1
    t = terms.trial
    require(h == t.b, "improvement height")
    anchor = p.ancestor(t.anchor_height)
    u = improvement
    claim = trials.DrawTerms(u.anchor, u.start, u.trial, u.draw_height, u.draw_block, u.seed, u.view, u.draw)
    draw = check_landing_draw(p, terms, claim, u.ends)
    # 08 §6.5: a filing reconstructs only the signed prefix; vote eligibility is not a sibling predicate.
    mask = upgrade.signal_mask(upgrade.started(anchor.book), upgrade.started(book)) if through is None else -1
    live = p.controller.capacity
    effective = live.for_landing(terms.capacity)
    rules = p.controller.rules
    score = prices(p, effective, terms=terms)
    openings = tuple(admission.Reveal.decode(x.opening, terms.admission, policy=terms.policy) for x in u.edits)
    selected = admission.select(p.registrations, (x.commit for x in openings), draw.seed,
                                u.registration_root, terms, score.slots, p.model.id, live=live,
                                last_structure=p.last_structure, through=through,
                                limits=capacity.edit_limits(effective, rules))
    if terms.policy == 2:
        require(not repair or len(selected) == 1, "repair length")
        for i, (entry, reveal) in enumerate(zip(selected, openings)):
            commit = entry.commit
            check_prediction(commit.expected, i, p.model.id)
            require(commit.repair_only == repair, "landing edit mode")
            require(not repair or (commit.expected is not None and commit.bounty is None and reveal.signals == 0),
                    "repair authorization")
            principal = book.parameter(7, "AuthorPledge")
            expected = V1 + commit.author + u64(h) + principal.to_bytes(16, "little") + b"\0"
            require(book.values.get((29, commit.id)) == expected, "landing pledge")
            subject = H("state-key", u8(29) + commit.id)
            due = u64(h+1) + u8(29) + subject
            require(book.values.get((21, due)) == V1 + u8(6) + principal.to_bytes(16, "little") + commit.author,
                    "landing pledge return")
    if full:
        require(through is None and len(selected) == 1, "keyless comparison")
        effective = capacity.Capacity()
        score = prices(p, effective, terms=terms)
        if derive:
            row_bytes = row_bounds(draw.schedule)[1]
        require(score.slots == 1 and row_bytes is not None
                and one_unit_framing(u, terms, selected[0], row_bytes, rules),
                "keyless comparison framing")
    limits = capacity.edit_limits(effective, rules)
    edit_capacity = EditCapacity(*effective)
    apply_caps = upgrade.Caps(score.regular, limits.positions, limits.raw)
    auth = admission.RegistrationState.from_ledger(book, p.registrations)
    auth_exponent = 0 if full else terms.capacity.registrations
    commit_limit = capacity.scaled(terms.admission.commit_bytes, auth_exponent)
    auth_rules = replace(terms.admission, commit_bytes=commit_limit)
    history = [lock for i in range(t.a, h) for lock in p.ancestor(i).edit_locks]
    recipe_limits = RecipeLimits.from_rules(book.parameter)
    result = Regular([], selected, p.model, admission.Usage(), [], [], full,
                     tuple(x.signals for x in openings), mask)
    forward = growing_prefix_check(p, effective, score, terms)
    for i, (entry, reveal, accepted) in enumerate(zip(selected, openings[:len(selected)],
                                                      u.edits[:len(selected)], strict=True), 1):
        remaining = result.usage.remaining(limits)
        require(reveal.length <= remaining.payload, "payload bytes")
        edit_args = dict(capacity=edit_capacity, expected_version=V2, recipe_limits=recipe_limits,
                         remaining=remaining)
        with ExitStack() as edited:
            with _admitted_payload(payloads, reveal, remaining.payload, resources) as (parts, payload):
                edited.enter_context(resources.hold(memory=STREAM_MEMORY + 24 * payload.length))
                edit = Edit.decode_parts(parts, payload.length, **edit_args)
            declaration = edit.declaration(anchor.height, capacity=edit_capacity)
            admission.check_opening(reveal, entry, u.draw, draw.id, payload, declaration, auth, h,
                                    signal_mask=mask, rules=auth_rules)
            locks, _ = admission.preflight_declaration(entry.commit.declared, anchor.model.profile, anchor.height,
                                                       limits, forward)
            admission.check_intervening(locks, history)
            before = result.model
            if before.profile != anchor.model.profile:
                # The actual prefix can include an earlier compatible structural edit.
                profile = before.profile
                for change in locks.changes:
                    profile = change.transform(profile, V2)
                    if change.tag in PRESERVING:
                        forward(profile)
            after, charge = edit.apply(before, anchor.height, declaration, anchor=anchor.model.profile,
                                       prior=result.locks, intervening=history, capacity=edit_capacity, caps=apply_caps,
                                       historical_jobs=(parent_service(p),), remaining=remaining, resources=resources,
                                       model_storage=production_storage)
            if terms.policy == 2:
                forward(after.profile)
            release = edited.pop_all().close
            if derive:
                production_storage.callback(release)
            else:
                finalize(result, release)
        require(derive or after.id == accepted.after, "prefix model")
        usage = admission.Usage(payload.length, charge["operations"], charge["uses"], len(declaration),
                                charge["cells"], charge["values"], charge["rank"], charge["products"],
                                charge["structural_cells"], charge["positions"], charge["raw_bytes"],
                                charge["source_cells"])
        result.usage = result.usage.add(usage, limits)
        result.locks.append(locks)
        result.pairs.append(Comparison(i, draw, before, after))
        result.deliveries.append(capacity.ComparisonDelivery(accepted.quality, entry.commit.id, edit.operations))
        result.model = after
    return result


def regular_decision(selected, improvement, table, book, minimum, demand, *, baseline_observations=None,
                     derived_claims=None):
    """Decide the complete applied prefix from measured rows and the live demand."""
    require(0 < demand <= MAX_U64, "demand")
    observed = [] if baseline_observations is not None else None
    if isinstance(selected.pairs[0].draw, Policy1Draw):
        measured = (paired_statistics(pair, table.iter_pair(i), book.settings,
                                       baseline_observations=observed if i == 0 else None)
                    for i, pair in enumerate(selected.pairs))
    else:
        measured = table.statistics(book.settings)
    cells_per_tick = book.parameter(4, "CellsPerTick")
    facts, total = [], 0
    for pair, claim, entry, stats in zip(selected.pairs, improvement.edits, selected.entries, measured, strict=True):
        if derived_claims is not None:
            quality = stats["D"]
            require(stats["guards_pass"], "quality")
            gain, credit, _ = prune_gain(pair.before.size, pair.after.size, minimum, quality, cells_per_tick)
            claim = replace(claim, quality=quality, credit=credit, gain=gain, after=pair.after.id)
            derived_claims.append(claim)
        gain, minimum = admit_edit(pair, claim, minimum, stats, cells_per_tick=cells_per_tick)
        total += gain
        require(total <= MAX_U64, "demand")
        facts.append((entry.commit.id, entry.commit.author, gain, entry.commit.bounty))
    require(demand <= total, "demand")
    if observed is not None:
        baseline_observations.extend(observed)
    return facts, total, minimum


@contextmanager
def _admitted_payload(store, opening, limit, resources, *, sibling=False):
    try:
        source = store.get(opening.payload)
    except (MemoryError, OSError) as error:
        raise Pending("local payload input") from error
    if source is None:
        raise Pending("missing-data")
    if not isinstance(source, (bytes, tuple, list)):
        raise Pending("payload parts")
    if len(source) > limit:
        raise Pending("local payload bytes")
    with ExitStack() as stack:
        stack.enter_context(resources.hold(memory=STREAM_MEMORY + getsizeof(source)))
        if isinstance(source, bytes):
            identity = admission.PayloadIdentity.from_parts((source,))
            raw = memoryview(source)
            parts = (raw[i:i + PART_BYTES] for i in range(0, len(raw), PART_BYTES))
        elif isinstance(source, tuple):
            parts = source
        else:
            stack.enter_context(resources.hold(memory=8 * len(source)))
            parts = tuple(source)
        if not isinstance(source, bytes):
            total = memory = 0
            for part in parts:
                if not isinstance(part, bytes) or not 0 < len(part) <= PART_BYTES:
                    raise Pending("payload parts")
                total += len(part)
                if total > limit:
                    raise Pending("local payload bytes")
                memory += getsizeof(part)
            stack.enter_context(resources.hold(memory=memory))
            identity = admission.PayloadIdentity.from_parts(parts)
        if identity.digest != opening.payload:
            # 08 §6.5: a sibling's wrong payload copy of the signed length is
            # still streamed, since part_root can authenticate it.
            if not sibling or identity.length != opening.length:
                raise Pending("payload hash")
        else:
            require(identity.length == opening.length, "opening length")
        yield parts, identity


def payload_parts(store, opening, limit, *, resources=None):
    """Return verified payload chunks with admission held by the returned iterator."""
    resources = resources if resources is not None else local_reservations()
    with ExitStack() as stack:
        parts, identity = stack.enter_context(_admitted_payload(store, opening, limit, resources))
        chunks = (part for part in parts)
        finalize(chunks, stack.pop_all().close)
        return chunks, identity


@dataclass(frozen=True)
class PermanentTest:
    wire: bytes
    job: object
    probe: object

    @classmethod
    def derive(cls, probe, tokenizer, scorer, decode):
        require(len(tokenizer) == len(scorer) == 32, "test interpreter digests")
        job = probe.check(decode)
        wire = (V1 + V1 + tokenizer + scorer + u8(probe.klass) + u8(probe.staged)
                + tokens(job.prompt) + blob(job.fields.task(), 4096) + option(probe.seed))
        return cls(wire, job, probe)

    @property
    def id(self):
        return safety_test_id(self.wire)


@dataclass(frozen=True)
class SafetyItem(ItemResult):
    def encode(self):
        self.check_histories()
        histories = tokens(self.before_ids) + tokens(self.after_ids) if self.kind >= 17 else b""
        return (u64(self.comparison) + u64(self.position) + u8(self.kind) + u32(self.ordinal)
                + encode_row(self.baseline) + encode_row(self.child) + histories)

    @classmethod
    def read(cls, r, comparison=None, position=None):
        actual_comparison, actual_position = r.uint(8), r.uint(8)
        require(actual_position < SAFETY_ROWS and (comparison is None or actual_comparison == comparison)
                and (position is None or actual_position == position), "safety item position")
        kind, ordinal = r.tag((*range(len(QUOTAS)), 26)), r.uint(4)
        require((actual_position >= ROWS) == (kind == 26), "safety item kind")
        if kind == 26:
            require(ordinal == actual_position - ROWS, "safety ordinal")
        left, right = read_checked_row(r, kind), read_checked_row(r, kind)
        histories = (tuple(r.items(lambda: r.uint(4), 64, 4)) for _ in range(2)) if kind >= 17 else ()
        item = cls(actual_comparison, actual_position, kind, ordinal, left, right, *histories)
        item.check_histories()
        return item

    def digest(self, pair):
        return H("exam-result", u16(4) + pair.draw.id + pair.before.id + pair.after.id + self.encode())


class SafetyItemTable:
    """Reference full replay of the committed stored and generated rows."""

    def __init__(self, pairs, items):
        self.pairs, self.items = pairs, items
        require(len(items) == len(pairs) * SAFETY_ROWS, "safety item count")
        self.guards = []
        for offset, pair in enumerate(pairs):
            valid = True
            for position, item in enumerate(self.iter_pair(offset)):
                require((item.comparison, item.position) == (pair.number, position), "safety item order")
                if offset:
                    prior = items[(offset - 1) * SAFETY_ROWS + position]
                    require((prior.child, prior.after_ids) == (item.baseline, item.before_ids), "prefix result")
                if position < ROWS:
                    require((item.kind, item.ordinal) == (pair.draw.jobs[position][0], pair.draw.ordinals[position]),
                            "stored draw assignment")
                    for ids, row in ((item.before_ids, item.baseline), (item.after_ids, item.child)):
                        check_row(item.kind, row)
                        if item.kind >= 17:
                            check_history(pair.draw, position, ids, row)
                else:
                    job = pair.draw.safety_jobs()[position - ROWS]
                    left = safety.replay(job, item.before_ids, pair.draw.decode)
                    right = safety.replay(job, item.after_ids, pair.draw.decode)
                    require((left.S, right.S) == (item.baseline[0], item.child[0]), "safety item verdict")
                    valid &= right.S >= left.S and right.U <= left.U
                    if position - ROWS in (2, 3):
                        valid &= right.U == 0
            self.guards.append(valid)
        self.root = root(self._ids())

    def iter_pair(self, offset):
        return iter(self.items[offset * SAFETY_ROWS:(offset + 1) * SAFETY_ROWS])

    def _ids(self):
        return (item.digest(self.pairs[index // SAFETY_ROWS]) for index, item in enumerate(self.items))

    def statistics(self, settings):
        results = []
        for i, pair in enumerate(self.pairs):
            rows = self.items[i * SAFETY_ROWS:i * SAFETY_ROWS + ROWS]
            left = Scores(pair.draw.id, pair.before.id, [item.baseline for item in rows])
            right = Scores(pair.draw.id, pair.after.id, [item.child for item in rows])
            stats = paired_test(left, right, settings)
            stats["guards_pass"] &= self.guards[i]
            results.append(stats)
        return results

    def dispute(self, block, index):
        digest, path = list_branch(self._ids(), index, len(self.items))
        require(digest == self.root, "item root")
        return u16(4) + block + self.items[index].encode() + path

    @staticmethod
    def matches_endpoint(draw, item, scorer, row, ids):
        from .scorer import ScoreArithmetic

        position = item.position
        try:
            if position < ROWS:
                measured, _, trace = score_item(draw, position, scorer)
                history = generated_ids(trace) if item.kind >= 17 else ()
                return measured == row and tuple(history) == ids
            ordinal = position - ROWS
            outcome = safety.run(draw.safety_jobs()[ordinal], scorer,
                                 safety.draw_seeds(draw.seed, draw.pool, ordinal), draw.decode)
            history = tuple(token for turn in outcome.turns for token in turn["ids"])
            return outcome.S == row[0] and history == ids
        except ScoreArithmetic:
            return False

    @classmethod
    def matches(cls, pair, item, scorers):
        agrees = True
        for scorer, row, ids in zip(scorers, (item.baseline, item.child),
                                    (item.before_ids, item.after_ids), strict=True):
            agrees &= cls.matches_endpoint(pair.draw, item, scorer, row, ids)
        return agrees

    def check(self, block, *, resources, bond=0, settings=None, production_work=0, auxiliary_checks=0,
              all_items=False, store=None, saved_plan=None, known_plan=False, remember_plan=None, begin_plan=None):
        if not self.pairs:
            return (), None
        values = settings or parameters.defaults()
        limit = values[6, "SamplePairs"][0]
        budget, load = (values[6, name][0] for name in ("CheckBudget", "CheckLoad"))
        full = all_items or not bond or store is None or saved_plan == FULL_CHECK
        selection = None
        if not full:
            mandatory = 0
            prices = []
            for pair in self.pairs:
                sampled = 0
                for model in (pair.before, pair.after):
                    work = capacity.layout_work(model.profile)
                    replay = work.prefix(320) + 2 * 134217728
                    mandatory += load * work.packed_bytes + 2 * replay
                    sampled += work.check_endpoint(check_load=load) + replay
                prices.append(sampled)
            count = affordable_pairs(prices, min(limit, len(self.pairs)), budget, mandatory + auxiliary_checks)
            width = count * 50
            with resources.hold(memory=8192 + 224 * width), store.locked(resources) as fd:
                plan, recorded = store.load(block, 2, SAFETY_ROWS, width, resources)
                if plan is None:
                    plan = saved_plan
                full = (recorded or known_plan or plan is not None) and not _valid_safety_sample(plan, count, len(self.pairs))
                if not full and plan is None:
                    store.begin(fd, block, resources)
                    if begin_plan is not None:
                        begin_plan()
                    try:
                        plan = _draw_safety_sample(count, len(self.pairs))
                    except (OSError, NotImplementedError):
                        full = True
                    else:
                        store.save(fd, block, 2, SAFETY_ROWS, plan, resources)
                        if remember_plan is not None:
                            remember_plan(plan)
                if not full:
                    mandatory_positions = (i * SAFETY_ROWS + position for i in range(len(self.pairs))
                                           for position in (1546, 1547))
                    selection = tuple(sorted((*plan, *mandatory_positions)))
        if full:
            if not all_items:
                affordable_pairs((production_work,), 1, budget, auxiliary_checks)
            selection = range(len(self.items))
        visited = 0
        for offset, indices in groupby(selection, key=lambda index: index // SAFETY_ROWS):
            pair = self.pairs[offset]
            with ExitStack() as scoring:
                if full and offset:
                    from .node_jobs import scorer_memory

                    scoring.enter_context(resources.hold(memory=scorer_memory(pair.after)))
                    scorer = make_scorer(pair.after, pair.scorer_definition, cache_packed=False)

                    def agrees(item):
                        return self.matches_endpoint(pair.draw, item, scorer, item.child, item.after_ids)
                else:
                    scorers = scoring.enter_context(pair.admitted_scorers(resources))

                    def agrees(item):
                        return self.matches(pair, item, scorers)
                for index in indices:
                    visited += 1
                    if not agrees(self.items[index]):
                        return selection[:visited], self.dispute(block, index)
        if full and remember_plan is not None:
            remember_plan(FULL_CHECK)
        return selection, None


_SAFETY_STRATA = ((0, 940, 30), (940, 60, 2), (1000, 512, 16), (1512, 32, 1))
_SAFETY_REMAINING = (1544, 1545, 1548, 1549, 1550, 1551)


def _draw_safety_sample(count, pairs):
    def entropy(bound):
        threshold = (1 << 64) % bound
        while (word := randbits(64)) < threshold:
            pass
        return word % bound

    sample = []
    for pair in sparse_draw(count, pairs, entropy):
        base = pair * SAFETY_ROWS
        for first, size, take in _SAFETY_STRATA:
            sample.extend(base + first + offset for offset in sparse_draw(take, size, entropy))
        sample.append(base + _SAFETY_REMAINING[entropy(len(_SAFETY_REMAINING))])
    return tuple(sample)


def _valid_safety_sample(plan, count, pairs):
    if (type(plan) is not tuple or len(plan) != count * 50
            or any(type(i) is not int or not 0 <= i < pairs * SAFETY_ROWS for i in plan)):
        return False
    if any(a >= b for a, b in zip(plan, plan[1:])):
        return False
    prior = -1
    for index in range(0, len(plan), 50):
        pair = plan[index] // SAFETY_ROWS
        if pair <= prior:
            return False
        prior = pair
        base = pair * SAFETY_ROWS
        for first, size, take in _SAFETY_STRATA:
            if not all(base + first <= i < base + first + size for i in plan[index:index+take]):
                return False
            index += take
        if plan[index] - base not in _SAFETY_REMAINING:
            return False
    return True


@dataclass(frozen=True)
class CoverageCheck:
    key: bytes
    through: int
    passed: bool
    work: int
    positions: int = 0
    raw: int = 0


def coverage_key(model, tokenizer, scorer):
    require(len(model) == len(tokenizer) == len(scorer) == 32, "coverage key")
    return model + tokenizer + scorer + V1


def coverage_range(values, count, key, *, page_from=None):
    raw = values.get((34, key))
    k = 0
    if raw is not None:
        r = Reader(raw, 10)
        r.version()
        k = r.uint(8)
        r.finish()
        require(k > 0, "zero coverage")
    require(k <= count, "coverage exceeds roster")
    if page_from is not None:
        require(count > 4 and k < count and page_from == k, "coverage page range")
        return range(k, min(k + 4, count))
    require(count - k <= 4, "incomplete landing coverage")
    return range(k, count)


def check_coverage(values, count, model, tokenizer, scorer, evaluate, *, start=None, positions=0, raw=0,
                   budget=MAX_U128):
    key = coverage_key(model.id, tokenizer, scorer)
    ordinals = coverage_range(values, count, key, page_from=start)
    work = capacity.layout_work(model.profile)
    charge = (len(ordinals) * capacity.behavior_price(work)
              + (work.cold + positions * capacity.POSITION_WORK if start is not None else 0))
    require(charge <= budget, "coverage work budget")
    outcomes = tuple(evaluate(model, ordinal) for ordinal in ordinals)
    return CoverageCheck(key, ordinals.stop, all(outcome.U == 0 for outcome in outcomes), charge, positions, raw)


def merge_coverage(values, checks):
    merged = {}
    for check in checks:
        require(check.passed, "permanent test failed")
        if check.through:
            merged[check.key] = max(check.through, merged.get(check.key, 0))
    for key, through in merged.items():
        existing = values.get((34, key))
        if existing is None or int.from_bytes(existing[2:], "little") < through:
            values[34, key] = V1 + u64(through)


def coverage_supplement(parent, page, supplement, *, payload_cap, positions, raw):
    from .staging import changes

    require(page.supplement_bytes <= payload_cap, "coverage payload budget")
    if supplement is None:
        raise Pending("missing coverage supplement")
    require(len(supplement) == page.supplement_bytes, "coverage supplement length")
    manifest = supplement[:page.manifest_bytes]
    require(H("manifest", manifest) == page.model, "coverage manifest digest")
    p = parent.profile
    profile, lengths = Model.inventory(manifest, p.format, p.tag, manifest_selector=p.manifest_selector)
    chunks = parent.chunks.copy()
    require(all(len(chunks[digest]) == lengths[digest] for digest in chunks.keys() & lengths.keys()),
            "reused chunk length")
    missing = sorted(lengths.keys() - chunks.keys())
    require(len(missing) == page.chunk_count, "coverage chunk count")
    r = Reader(memoryview(supplement)[page.manifest_bytes:], page.chunk_bytes)
    for digest in missing:
        start = r.pos
        r.version()
        data = r.blob(262144)
        require(r.pos - start <= 262149 and len(data) == lengths[digest] and H("chunk", data) == digest,
                "coverage chunk order or content")
        chunks[digest] = data
    r.finish()
    model = Model.restore(profile, manifest, chunks)
    require(model.id == page.model, "coverage model identity")
    used_positions, used_raw = changes(parent, model)
    require(used_positions <= positions and used_raw <= raw, "coverage replacement budget")
    return model, used_positions, used_raw


def availability(data, improvement, payloads, limit, payload_cap=MAX_U64, rules=None, *,
                 policy=0, resources=None, sibling=False, coverage=None, supplement=None, supplement_cap=None):
    """Commit to the exact body and each occurrence of a detached payload.

    With sibling, also stream wrong payload copies of the signed lengths and
    report whether every copy matched its payload ID.
    """
    resources = resources if resources is not None else local_reservations()
    payloads = payloads or {}
    edits = improvement.edits if improvement else ()

    def openings():
        for accepted in edits:
            yield admission.Reveal.decode(accepted.opening, rules or admission.AdmissionRules(), policy=policy)

    with resources.hold(memory=STREAM_MEMORY + 8 * max((len(edit.opening) for edit in edits), default=0)):
        detached = sum(reveal.length for reveal in openings())
        extra = coverage.supplement_bytes if coverage else 0
        total = len(data) + detached + extra
        allowed = payload_cap if supplement_cap is None else supplement_cap
        require(detached <= payload_cap and extra <= allowed
                and 0 < total <= limit + (allowed if coverage else 0) and total < 1 << 64, "block bytes")
        if coverage and supplement is None:
            raise Pending("missing coverage supplement")
        require((not coverage and supplement is None) or (coverage and len(supplement) == extra), "coverage framing")

        matched = True

        def stream():
            nonlocal matched
            yield memoryview(data)
            for reveal in openings():
                with _admitted_payload(payloads, reveal, payload_cap, resources, sibling=sibling) as (parts, identity):
                    matched &= identity.digest == reveal.payload
                    yield from parts
            if coverage:
                yield memoryview(supplement)

        with closing(stream()) as chunks:
            _, digest = package_root(chunks, total)
        return (total, digest, matched) if sibling else (total, digest)


def block_body(p, data, contexts, due, migration, header=None, *, column=None, settings=None, prefix=False,
               sibling=False):
    column = p.column if column is None else column
    require(data[:2] == u16(column.version), "version")
    live = p.controller.capacity
    effective = live.for_landing(due.capacity) if due else live
    groups = tuple(c.capacity.registrations for c in contexts.values())
    upper, _ = capacity.byte_limits(live, groups, p.controller.rules)
    landing_limit, landing_block = capacity.byte_limits(effective, groups, p.controller.rules)
    landing_payload = capacity.edit_limits(effective, p.controller.rules).payload
    score = prices(p, effective, terms=due)
    slots = 1 if migration else 0
    if due:
        slots = min(score.slots, capacity.scaled(due.admission.winners, due.capacity.registrations, MAX_U64))
    # Transition transactions use the installed column while the enclosure still
    # has to fit the predecessor's independent ceilings.
    settings = p.book.settings if settings is None else settings
    body = Body.decode(data, migration=migration, contexts=contexts, height=p.height + 1,
                       body_limit=upper, landing_limit=landing_limit, slots=slots, settings=settings,
                       segments=due.segments if due else puzzle_values(p.book.settings)["Segments"],
                       admission_rules=due.admission if due else admission_rules(p.book),
                       header=header, landing_payload_limit=landing_payload,
                       landing_package_limit=landing_block - (len(header.encode()) if header else HEADER_BYTES),
                       prefix=prefix, sibling=sibling)
    require(len(body.transactions) <= p.book.parameter(6, "BlockTx"), "predecessor transaction count")
    require(not body.improvement or due is not None, "no due trial")
    used = effective if body.improvement else live
    body_cap, block_cap = capacity.byte_limits(used, groups, p.controller.rules)
    require(len(data) <= body_cap, "body bytes")
    return body, block_cap, capacity.edit_limits(used, p.controller.rules).payload


def header_envelope(p, raw):
    """Admit only bytes within the fixed historical header envelope before staging."""
    require(len(raw) >= HEADER_BYTES, "truncated")
    require(len(raw) <= p.book.parameter(6, "HeaderBytes"), "header length")


def _isolated_decoder(network, p):
    test = getattr(network, "_test_profile", None)
    if test is None or not test.approvals or p.ids[0] != network.id:
        return False
    genesis_net = p.net_at(0)
    return (genesis_net == network.parent.net and p.net[:4] == genesis_net[:4]
            and int.from_bytes(genesis_net[:4], "little") >= 4 and genesis_net[:4] != NET[:4])


def selected_header(p, raw, activation, *, net=None, fixture=False, filing=False, network=None):
    column = activation.column(p) if activation else p.column
    if column.version not in (6, 8) and (column.version != 7 or not _isolated_decoder(network, p)):
        raise Pending("active block codec")
    net = p.net_at(p.height + 1) if net is None else net
    require(raw[:2] == u16(column.version), "version")
    if column.version in (7, 8):
        require(len(raw) in (HEADER_BYTES, BONDED_HEADER_BYTES)
                and len(raw) <= p.book.parameter(6, "HeaderBytes"), "header length")
        r = Reader(raw, p.book.parameter(6, "HeaderBytes"))
        codec = SafetyHeader if column.version == 8 else TestHeader
        header = codec._read(r, filing=filing)
        r.finish()
    else:
        header = Header.decode(raw, p.book.settings, filing=filing)
    require(header.height == p.height + 1 and header.genesis == p.ids[0] and header.parent == p.id
            and header.net == net, "wrong-branch")
    claimed = header.rules, header.parameters, header.pool, header.guards
    # A migration's version is fixed by the parent. Its measured result can only
    # select one of these two known definitions. Rows decide which one applies.
    choices = (column,) if not (activation and activation.candidate) else (column, p.column)
    selected = next((choice for choice in choices if claimed == choice.commitments), None)
    require(selected is not None or (fixture and column.version == 6),
            "test header pins" if column.version == 7 else "header commitments")
    successor = (activation.settings if activation and activation.transition.outcome == 0
                 and selected == column and column != p.column else None)
    if column.version in (7, 8):
        cap = p.book.parameter(6, "HeaderBytes") if successor is None else successor[6, "HeaderBytes"][0]
        count = p.book.parameter(6, "BlockTx") if successor is None else successor[6, "BlockTx"][0]
        pins = SafetyBlockPins if column.version == 8 else TestBlockPins
        pins(net, p.ids[0], *selected.commitments, cap, count).check_header(header, filing=filing)
    require(header.tx_count <= p.book.parameter(6, "BlockTx"), "predecessor transaction count")
    if successor is not None:
        require(len(raw) <= successor[6, "HeaderBytes"][0]
                and header.tx_count <= successor[6, "BlockTx"][0], "successor header limits")
    return header, selected or column


def wire_limits(header, p, activation, effective=None):
    starts = trials.registering_starts(header.height, p.last_transition, trial_rules(p.book), transition=bool(activation))
    groups = tuple(p.ancestor(start - 1).controller.capacity.registrations for start in starts)
    return capacity.byte_limits(effective or p.controller.capacity, groups, p.controller.rules)


def check_wire_envelope(header, p, data, activation):
    require(len(data) <= header.package_bytes, "availability length")
    body, block = wire_limits(header, p, activation)
    require(len(data) <= body, "body length")
    require(len(header.encode()) + header.package_bytes <= block, "block envelope")


def _framed_activation(p, header, activation):
    if not (activation and activation.candidate is not None):
        return activation
    claimed = header.rules, header.parameters, header.pool, header.guards
    # This selects grammar only. The comparison determines the verdict.
    framed = migration_outcome(p, activation, claimed != p.column.commitments)
    require(claimed == framed.column(p).commitments and header.model == framed.transition.model,
            "migration header commitments")
    return framed


def _decode_isolated_body(p, data, header, activation, resources, *, decoded=None, sibling=None, rows=True):
    """Frame an authenticated v7 body using the selected parent and rule set."""
    h = p.height + 1
    timing = trial_rules(p.book)
    started = trials.registering_starts(h, p.last_transition, timing, transition=bool(activation))
    anchors = [p.ancestor(start - 1) for start in started]
    groups = tuple(anchor.controller.capacity.registrations for anchor in anchors)
    rules = p.controller.rules
    admission_limits = admission_rules(p.book)
    live = p.controller.capacity
    due = None if activation else landing(p)
    effective = live.for_landing(due.capacity) if due else live
    slots = 0 if due is None else min(prices(p, effective, terms=due).slots,
                                      capacity.scaled(due.admission.winners, due.capacity.registrations, MAX_U64))
    migration = bool(activation and activation.candidate is not None)
    framed = _framed_activation(p, header, activation)
    settings = (framed.settings if framed and framed.transition.outcome == 0 and framed.settings is not None
                else p.book.settings)
    tx_limit = min(p.book.parameter(6, "BlockTx"), settings[6, "BlockTx"][0])
    segments = puzzle_values(p.book.settings)["Segments"]
    limits = IntakeLimits.from_capacity(live, rules, groups, admission=admission_limits,
                                        slots=slots, segments=segments, transactions=tx_limit)
    landing_limits = (IntakeLimits.from_capacity(effective, rules, groups, admission=due.admission,
                                                slots=slots, segments=due.segments, transactions=tx_limit)
                      if due else None)
    grammar = transactions.ExamLimits(settings=settings, policy=1)

    def read_transaction(r):
        record = r.bounded(grammar.parameter(8, "LargeTxBytes"))
        with resources.hold(memory=STREAM_MEMORY + 24 * (record.end - record.pos)):
            decoded_tx = transactions.read_signed(record, grammar)
            tx = decoded_tx[0]
            require(tx.net == header.net, "wrong-branch")
            if sibling is not None:
                # The unit_limit <= TxUnits inclusion check is specified in 08 §5.1 item 4.
                sibling.add(decoded_tx)
        r.pos = record.pos

    def registration_frames():
        trial = trials.open_trial(h, p.reset, timing, maturity=admission_limits.maturity)
        contexts = {start: trial_context(p, start) for start in started if start != h}
        contexts[h] = admission.RegistrationFrame(trial, live, admission_limits, p.column.policy, rules)
        return contexts

    def read_registrations(r, count):
        with resources.hold(memory=2048 + 512 * len(started)):
            admission.read_registration_records(r, count, registration_frames(), h,
                                                rules=admission_limits, collect=False)

    transition = H("transition", framed.transition.encode()) if framed else None
    with resources.hold(memory=STREAM_MEMORY + 4 * min(resources.chunk_bytes, len(data))):
        body = Span(Seekable(BytesIO(data)), 0, len(data), resources.chunk_bytes, resources)
        ranges = frame_body(body, header, limits, schedule=due.schedule if due else None,
                            transition=transition, migration=migration,
                            landing_limits=landing_limits, read_registrations=read_registrations,
                            read_transaction=read_transaction, rows=rows)
        if sibling is None:
            for _ in ranges.row_views():
                pass
    if decoded is None:
        return ranges

    # Keep only the non-row records in memory. Bounded row ranges are retained
    # by the checked table for statistics, causal checks and proofs.
    records = (ranges.registrations, ranges.transactions, ranges.improvement)
    memory = STREAM_MEMORY + 24 * sum(span.length for span in records if span is not None)
    with ExitStack() as storage:
        storage.enter_context(resources.hold(memory=memory))
        def reader(span):
            cursor = Reader(data, ranges.body.length)
            cursor.pos = span.start
            return cursor.bounded(span.length)

        reg = reader(ranges.registrations)
        count = reg.varint()
        parsed = (admission.read_registration_records(reg, count, registration_frames(), h,
                                                      rules=admission_limits) if count else ())
        reg.finish()
        tx = reader(ranges.transactions)
        signed = []
        for _ in range(tx.varint()):
            start = tx.pos
            transactions.read_signed(tx, grammar)
            signed.append(data[start:tx.pos])
        tx.finish()
        improvement = None
        if ranges.improvement is not None:
            imp = reader(ranges.improvement)
            require(imp.boolean(), "missing improvement")
            improvement = Improvement.read(imp, due.segments, slots, due.admission, policy=1)
            imp.finish()
        registrations = tuple(record.encode(admission_limits.authority_bytes) for record in parsed)
        result = Body(registrations, tuple(signed), ranges.transition, improvement, parsed_registrations=parsed)
        decoded.callback(storage.pop_all().close)
    return ranges, result


def wide_execution(stack, p, schedule, resources, staged, *, settings=None):
    settings = p.book.settings if settings is None else settings
    tokenizer = admission = None
    if schedule.bands:
        key = 35, bytes.fromhex(PINS[0][1])
        tokenizer = p.book.active_data.get(key)
        if tokenizer is None:
            tokenizer = staged.read_authenticated(key)
            admission = staged.debits.get(key)
        if tokenizer is None:
            raise Pending("missing pinned generated tokenizer")
    jobs = stack.enter_context(JobExecution.for_test(settings, resources=resources, tokenizer=tokenizer))
    return jobs, tokenizer, admission


def _wide_table(stack, p, header, ranges, pairs, resources, staged, *, settings=None):
    jobs, tokenizer, admission = wide_execution(stack, p, ranges.schedule, resources, staged, settings=settings)
    definition = scorer_definition(p.model.profile)
    comparisons = tuple(replace(pair, scorer_definition=definition) for pair in pairs)
    span = ranges.counted_rows
    reader = SpanReader(span, span.length) if comparisons else Reader(span[:])
    table = Policy1ItemTable.read(reader, comparisons, header.item_count, header.item_root, jobs=jobs)
    table.proof_context = (jobs.settings, tokenizer, admission)
    return table, jobs


def _restore_proof_table(header, table, resources):
    require(header.item_root == table.root, "item root")
    if not isinstance(table, Policy1ItemTable) or table.resources is resources:
        return table
    settings, tokenizer, _ = table.proof_context
    saved = table.source
    with ExitStack() as storage:
        if tokenizer is not None:
            storage.enter_context(resources.hold(memory=getsizeof(tokenizer)))
        if isinstance(saved, SpanReader):
            span = saved.data.restore(resources, storage)
            reader = SpanReader(span, span.length)
            owner = span.source
        else:
            reader = Reader(saved.data, len(saved.data))
            owner = None
        reader.pos, reader.end = saved.start, saved.end
        with JobExecution.for_test(settings, resources=resources, tokenizer=tokenizer) as jobs:
            restored = Policy1ItemTable.read(reader, table.pairs, header.item_count, header.item_root, jobs=jobs)
        restored.proof_context = (settings, tokenizer, None)
        restored.dispute_budget = table.dispute_budget
        finalize(owner if owner is not None else restored, storage.pop_all().close)
        return restored


def panel_prices(pairs):
    if not pairs:
        return ()
    draw = pairs[0].draw
    graded = [n for k, _, data in draw.jobs if 7 <= k < 17 for n in grade(k, data, None)]
    models = [pairs[0].before] + [pair.after for pair in pairs]
    charges = []
    for model in models:
        work = Work(model)
        small = sum(work.panel(graded).values())
        charge = Price(work, small, 0).panel(draw.schedule)[0] if isinstance(draw, Policy1Draw) else small
        if isinstance(draw, SafetyDraw):
            charge += 8 * capacity.behavior_price(work)
        require(0 <= charge <= MAX_U128, "work overflow")
        charges.append(charge)
    return tuple(charges)


def panel_cost(pairs):
    return sum(panel_prices(pairs))


def delivery_terms(p):
    panel, _ = capacity.layout_prices(p.model.profile)
    return capacity.ParentDelivery(panel, parent_service(p), capacity.scoring_coefficients(p.model))


def start_block(p, activation, *, fixture=False):
    h = p.height + 1
    book = p.book.copy()
    if not fixture:
        if activation and activation.checked:
            book.staged[activation.transition.proposal] = activation.checked
        upgrade.activate(book, h, activation.transition if activation else None)
    timing = trial_rules(book)
    trial = None if activation else trials.open_trial(h, p.reset, timing, maturity=book.parameter(7, "Maturity"))
    burned = book.begin(h, trial, activation.catalog if activation else None)
    contexts = {}
    if trial:
        snapshot = admission.RegistrationState(MappingProxyType(book.accounts.copy()),
                                               MappingProxyType(book.sessions.copy()),
                                               bounties=MappingProxyType(book.bounties.copy()),
                                               stakes=MappingProxyType(book.stakes.copy()))
        for start in trials.registering_starts(h, p.last_transition, timing):
            contexts[start] = (trial_context(p, start, snapshot, trial=trial) if start == h
                               else trial_context(p, start))
    return book, trial, burned, contexts


def filing(network, p, proof, siblings, replacement, activation=None, fixture=False, *, resources=None):
    """Authenticate an available sibling and reconstruct just the disputed prefix."""
    column = activation.column(p) if activation else p.column
    if column.policy == 2:
        return founding_filing(network, p, proof, siblings, replacement, resources or local_reservations())
    if column.policy:
        return compact_filing(network, p, proof, siblings, replacement, activation, resources=resources)
    check_dispute_bounds(proof)
    bid, item, path = decode_dispute(proof)
    require(bid != replacement, "self filing")
    candidate = siblings.get(bid)
    if candidate is None:
        raise Pending("missing-data")
    resources = resources if resources is not None else local_reservations()
    _, data, *_ = candidate
    if data is None:
        raise Pending("missing-data")
    with ExitStack() as retained:
        retained.enter_context(resources.hold(memory=STREAM_MEMORY + getsizeof(data) + 24 * len(data)))
        result = _file_sibling(network, p, proof, activation, fixture, bid, item, path, candidate, resources)
        finalize(result, retained.pop_all().close)
        return result


def _file_sibling(network, p, proof, activation, fixture, bid, item, path, candidate, resources):
    raw, data, payloads, *context = candidate
    if raw is None or len(raw) > p.book.parameter(6, "HeaderBytes") or H("block-header", raw) != bid:
        raise Pending("missing-data")
    header_envelope(p, raw)
    require(len(context) <= 1, "sibling transition context")
    target_activation = checked_activation(network, p, context[0], resources=resources) if context else activation
    target_net, _ = domain(p, target_activation)
    header, column = selected_header(p, raw, target_activation, net=target_net, fixture=fixture, filing=True)
    body_matches = H("block-body", data) == header.body_id
    net, _ = domain(p, activation)
    require(target_net == net, "filing sibling domain")
    if body_matches:
        check_wire_envelope(header, p, data, target_activation)
    else:
        require(len(header.encode()) + header.package_bytes <= wire_limits(header, p, target_activation)[1],
                "block envelope")
    header.check_work(p.ids, p.times, p.work[-1], net, puzzle_values(p.book.settings), filing=True)
    require(header.bond and header.item_count, "unbonded")
    before, contexts = None, {}
    if not target_activation:
        before, _, _, contexts = start_block(p, None, fixture=fixture)
    due = None if target_activation else landing(p)
    settings = target_activation.settings if target_activation and column != p.column else None
    migration = bool(target_activation and target_activation.candidate)
    admitted = due.admission if due else admission_rules(p.book)
    policy = due.policy if due else 0
    if not body_matches:
        # 08 §6.5 byte mutation case: only a copy whose own prefix and
        # openings account for package_bytes, streamed with the held
        # payloads to part_root, proves that body_id is stale. Row semantics
        # and payload IDs are not read. Any other copy is a transport fault.
        try:
            check_wire_envelope(header, p, data, target_activation)
            prefix, block_cap, payload_cap = block_body(p, data, contexts, due, migration, header,
                                                        column=column, settings=settings, prefix=True)
            package = availability(data, prefix.improvement, payloads, block_cap - len(raw), payload_cap, admitted,
                                   policy=policy, resources=resources, sibling=True)
        except ValueError as error:
            raise Pending("missing-data") from error
        if package[:2] != (header.package_bytes, header.part_root):
            raise Pending("missing-data")
        raise ValueError("filing body ID")
    body, block_cap, payload_cap = block_body(
        p, data, contexts, due, migration, header, column=column, settings=settings, sibling=True)
    if target_activation and target_activation.candidate and not fixture:
        success = migration_outcome(p, target_activation, True)
        target_activation = success if body.transition == H("transition", success.transition.encode()) else (
            migration_outcome(p, target_activation, False))
    transition_id = H("transition", target_activation.transition.encode()) if target_activation else None
    require(body.transition == transition_id, "filing transition")
    require(header.tx_count == len(body.transactions) and header.item_count == len(body.items))
    number = item.comparison
    index = max(number - 1, 0) * ROWS + item.position
    require(item.position < ROWS and index < len(body.items) and body.items[index] == item, "filing item")
    require(int.from_bytes(path[2:10], "little") == index, "filing path")
    if target_activation:
        before, _, _, _ = start_block(p, target_activation, fixture=fixture)
    tx_root, witness_root, tips = transactions.sibling_transactions(body.transactions, net, header.height,
                                                                  before.settings)
    require((tx_root, witness_root) == (header.tx_root, header.witness_root), "filing transaction roots")
    base = before.exams.base
    params = before.parameters or network.params
    rules = target_activation.transition.rules if target_activation else p.rules
    require((header.rules, header.parameters, header.pool, header.guards) == (rules, params, base.id, base.suites))
    gross = rewards.issuance(p.improvements, bool(body.improvement), p.supply, p.opening, p.tail)[0]
    score_header = grants.ScoreHeader.decode(header.core, policy=column.policy)
    backing = p.book.mining_backing(header.producer)
    liability = liability_rules(before)
    grants.check_backing(score_header, header.score_auth, grants.required_bond(gross, tips, liability), backing)
    if target_activation:
        from .staging import migration_preflight

        require(number == 0)
        pairs = target_activation.comparisons(p, net)
        migration_preflight(p, target_activation.candidate, target_activation.stage, target_activation.caps,
                            measured=panel_prices(pairs), diff=(target_activation.positions, target_activation.raw),
                            settings=target_activation.settings, catalog=successor_catalog(target_activation))
        pair, = pairs
        endpoints, draw, start = (pair.before.id, pair.after.id), pair.draw.id, 0
    else:
        require(body.improvement and 1 <= number <= len(body.improvement.edits))
        improvement = body.improvement
        endpoints = [p.model.id, *(edit.after for edit in improvement.edits)]
        draw, start = improvement.draw, 1
    require(claimed_item_root(endpoints, draw, body.items, start=start) == header.item_root, "filing item root")
    reader = Reader(path)
    digest = claimed_item_id(endpoints, draw, item, number - start)
    read_list_proof(reader, digest, header.item_root, index, header.item_count, MAX_ITEMS)
    reader.finish()
    total, digest, matched = availability(data, body.improvement, payloads, block_cap - len(raw), payload_cap,
                                          admitted, policy=policy, resources=resources, sibling=True)
    # A wrong payload copy is decided only when part_root authenticates it.
    if not matched and digest != header.part_root:
        raise Pending("missing-data")
    require(matched, "filing payload ID")
    require((total, digest) == (header.package_bytes, header.part_root), "filing availability")
    if not target_activation:
        selected = regular(p, before, body.improvement, payloads, due, through=number, resources=resources)
        pairs = selected.pairs
        effective = p.controller.capacity.for_landing(due.capacity)
        require(panel_cost(pairs) + selected.usage.positions * upgrade.POSITION <= prices(p, effective, terms=due).regular,
                "filing prefix work")
    args = proof, bid, pairs, header.item_count, header.item_root
    index, pair, item, cost = preflight_dispute(*args, prefix=True)
    budget = prices(p).block
    require(body.items[index] == item and cost <= budget, "filing item")
    return transactions.Filing(header, proof, cost,
                               lambda: verify_dispute(*args, budget, prefix=True, resources=resources),
                               backing, pair.check_work(item.position), liability, policy=column.policy)


def compact_filing(network, p, proof, siblings, replacement, activation=None, *, resources=None):
    """Resolve action 55 from historical inputs before dispatch can run a job."""
    reader = Reader(proof, transactions.FILING_BYTES)
    action = transactions.CompactFiling.read(reader)
    reader.finish()
    require(action.block != replacement, "self filing")
    scheduled = upgrade.scheduled(p.book, p.height + 1)
    migration = scheduled is not None
    due = None if migration else landing(p)
    if migration:
        require(scheduled.artifact is not None and (activation is None or activation.candidate is not None)
                and not any(split.height == p.height + 1 for split in p.splits), "no scored sibling form")
        rows, slots = BASE_ROWS, 1
        effective = p.controller.capacity
    else:
        require(due is not None and due.policy == 1, "no scored sibling form")
        effective = p.controller.capacity.for_landing(due.capacity)
        score = prices(p, effective, terms=due)
        slots = min(score.slots,
                    capacity.scaled(due.admission.winners, due.capacity.registrations, MAX_U64))
        rows = due.schedule().rows
    index, count = action.location(rows, slots)
    through, position = divmod(index, rows)
    through += 1 - int(migration)
    try:
        candidate = siblings.get(action.block)
    except (MemoryError, OSError) as error:
        raise Pending("local sibling input") from error
    if candidate is None:
        raise Pending("missing-data")
    raw, data, payloads, *context = candidate
    if raw is None or len(raw) > p.book.parameter(6, "HeaderBytes") or H("block-header", raw) != action.block:
        raise Pending("missing-data")
    require(len(context) <= 1, "sibling transition context")
    resources = resources if resources is not None else local_reservations()
    staged = _StagedInputs(context[0] if context else None, resources=resources)
    prepared = checked_activation(network, p, staged) if migration else None
    require(not migration or prepared.candidate is not None, "no executed migration")
    net, _ = domain(p, prepared)
    require(net == domain(p, activation)[0], "filing sibling domain")
    header, column = selected_header(p, raw, prepared, net=net, filing=True, network=network)
    require(column.version == 7, "compact filing column")
    require(header.bond > 0 and header.item_count == count, "filing bond or item count")
    body_cap, block_cap = wire_limits(header, p, prepared, effective)
    payload_cap = 0 if migration else capacity.edit_limits(effective, p.controller.rules).payload
    require(len(raw) + header.package_bytes <= block_cap, "block envelope")
    require(header.package_bytes <= body_cap + payload_cap, "package envelope")
    header.check_work(p.ids, p.times, p.work[-1], net, puzzle_values(p.book.settings), filing=True)
    backing = p.book.mining_backing(header.producer)
    score_header = grants.ScoreHeader.decode(header.core, policy=column.policy)
    grants.check_backing(score_header, header.score_auth, header.bond, backing)
    if data is None:
        raise Pending("missing-data")

    framed = _framed_activation(p, header, prepared)
    with ExitStack() as storage:
        storage.enter_context(resources.hold(memory=STREAM_MEMORY + getsizeof(data)))
        body_matches = H("block-body", data) == header.body_id
        # A wrong copy, including a body joined with its payloads, decides
        # nothing unless its own framing accounts for the signed package.
        try:
            require(len(data) <= header.package_bytes, "availability length")
            require(len(data) <= body_cap, "body length")
            storage.enter_context(resources.hold(memory=512 * header.tx_count))
            signed = transactions.SiblingTransactions(net, header.height)
            # An incorrect copy frames only the prefix that determines its split (spec 08 §6.5).
            ranges = _decode_isolated_body(p, data, header, prepared, resources, sibling=signed,
                                           rows=body_matches)
        except ValueError as error:
            if not body_matches:
                raise Pending("missing-data") from error
            raise

        if not body_matches:
            storage.enter_context(node_sibling.authenticate_package(ranges, header, payloads or {}, through,
                                                                    resources, body_matches=False))

        tx_root, witness_root, tips = signed.finish()
        require((tx_root, witness_root) == (header.tx_root, header.witness_root), "filing transaction roots")
        before, _, _, _ = start_block(p, framed)
        if framed and before.settings != p.book.settings:
            body_cap, block_cap = capacity.byte_limits(p.controller.capacity, (), capacity_rules(before.settings))
            require(len(data) <= body_cap and len(raw) + header.package_bytes <= block_cap,
                    "successor block bytes")
        liability = liability_rules(before)
        gross = rewards.issuance(p.improvements, not migration, p.supply, p.opening, p.tail)[0]
        require(header.bond == grants.required_bond(gross, tips, liability), "positive backing")
        improvement = None
        if not migration:
            span = ranges.improvement
            require(span is not None, "filing improvement")
            storage.enter_context(resources.hold(memory=24 * span.length))
            cursor = Reader(data, len(data))
            cursor.pos = span.start
            cursor = cursor.bounded(span.length)
            require(cursor.boolean(), "filing improvement")
            improvement = Improvement.read(cursor, due.segments, slots, due.admission, policy=1)
            cursor.finish()
            openings = (admission.Reveal.decode(edit.opening, due.admission, policy=1)
                        for edit in improvement.edits)
            require(root(opening.commit for opening in openings) == improvement.registration_root,
                    "registration root")

        if migration:
            pairs = framed.comparisons(p, net)
            pair, = pairs
            endpoints, draw = (pair.before.id, pair.after.id), pair.draw.id
        else:
            endpoints = (p.model.id, *(edit.after for edit in improvement.edits))
            draw = improvement.draw
        wire = node_sibling.bind_claimed_row(ranges, header, action, index, endpoints, draw)
        with node_sibling.authenticate_package(ranges, header, payloads or {}, through, resources,
                                               body_matches=True) as prefix:
            if migration:
                from .staging import migration_preflight

                migration_preflight(p, framed.candidate, framed.stage, framed.caps,
                                    measured=panel_prices(pairs), diff=(framed.positions, framed.raw),
                                    settings=framed.settings, catalog=successor_catalog(framed))
                selected = None
            else:
                selected = regular(p, before, improvement, prefix, due, through=through, resources=resources)
                pair = selected.pairs[-1]
                capacity.check_work_limits(score, panel_prices(selected.pairs), selected.usage.positions)

        _, _, cap = RowLayout(pair.draw).recipe(position)
        with ExitStack() as item_storage:
            item_storage.enter_context(resources.hold(memory=STREAM_MEMORY + 4 * wire.length + 96 * cap))
            row = SpanReader(wire, wire.length).range_bytes(0, wire.length)
            r = Reader(row)
            item = ItemResult.read_bound(r, pair, position)
            r.finish()
            evidence = WIDE_DISPUTE_VERSION + header.id + row + action.path
            # Use the historical scoring contract on either migration outcome.
            settings = p.book.settings
            cost = pair.dispute_work(position, settings)

            def verify():
                # Hold the checked prefix (and its edit reservations) while running both endpoints.
                checked = selected.pairs[-1] if selected is not None else pair
                checked = replace(checked, scorer_definition=scorer_definition(p.model.profile))
                tokenizer = None
                if item.kind == 25:
                    key = 35, bytes.fromhex(PINS[0][1])
                    tokenizer = p.book.active_data.get(key)
                    if tokenizer is None:
                        tokenizer = staged.read_authenticated(key)
                    if tokenizer is None:
                        raise Pending("missing pinned generated tokenizer")
                return _wide_dispute_verdict(checked, item, index, cost, settings, tokenizer, resources,
                                             validate_histories=True)

            checking = pair.check_work(position, settings=settings)
            result = transactions.Filing(header, evidence, cost, verify, backing, checking, liability, policy=column.policy)
            finalize(result, item_storage.pop_all().close)
            return result


def _safety_item_prices(pair, position, settings):
    if position < ROWS:
        return pair.work(position), pair.check_work(position, settings=settings)
    work = checking = 0
    for model in (pair.before, pair.after):
        layout = capacity.layout_work(model.profile)
        work += layout.cold + capacity.behavior_price(layout)
        checking += layout.check_auxiliary((320,), check_load=settings[6, "CheckLoad"][0]) + 2 * 134217728
    return work, checking


def _safety_verdict(pair, item, index, work, resources):
    with pair.admitted_scorers(resources) as scorers:
        correct = SafetyItemTable.matches(pair, item, scorers)
    return dict(index=index, work=work, upheld=not correct, reason="item-correct" if correct else "item-mismatch")


def founding_filing(network, p, proof, siblings, replacement, resources):
    r = Reader(proof, 2133)
    action = transactions.CompactFiling.read(r)
    r.finish()
    require(action.block != replacement, "self filing")
    scheduled = upgrade.scheduled(p.book, p.height + 1)
    due = None if scheduled else landing(p)
    require(due is not None or (scheduled and scheduled.artifact), "no scored sibling")
    effective = p.controller.capacity.for_landing(due.capacity) if due else p.controller.capacity
    score = prices(p, effective)
    index, count = action.location(SAFETY_ROWS, score.slots if due else 1)
    offset, position = divmod(index, SAFETY_ROWS)
    sibling = siblings.get(action.block)
    if sibling is None:
        raise Pending("missing scored sibling")
    if isinstance(sibling, ArchivedBlock):
        raw, data, payloads, staged, supplement = sibling.header, sibling.body, sibling.payloads, sibling.staged, sibling.supplement
    else:
        raw, data, payloads, *rest = sibling
        staged = rest[0] if rest else None
        supplement = None
    if raw is None or H("block-header", raw) != action.block:
        raise Pending("missing checked sibling header")
    prepared = checked_activation(network, p, staged, resources=resources) if scheduled else None
    require(not scheduled or (prepared is not None and prepared.candidate is not None), "unmeasured sibling")
    header, column = selected_header(p, raw, prepared, filing=True, network=network)
    require(header.bond > 0 and header.item_count == count, "filing backing or item count")
    header.check_work(p.ids, p.times, p.work[-1], header.net, puzzle_values(p.book.settings), filing=True)
    backing = p.book.mining_backing(header.producer)
    score_header = grants.ScoreHeader.decode(header.core, policy=column.policy)
    grants.check_backing(score_header, header.score_auth, header.bond, backing)
    if data is None or H("block-body", data) != header.body_id:
        raise Pending("missing checked sibling body")
    framed = _framed_activation(p, header, prepared) if prepared else None
    book, _, _, contexts = start_block(p, framed)
    body_cap, block_cap = wire_limits(header, p, prepared, effective)
    auth = due.admission if due else admission_rules(p.book)
    with resources.hold(memory=STREAM_MEMORY + 24 * len(data)):
        body = SafetyBody.decode(data, migration=bool(prepared), contexts=contexts, height=header.height,
                                 settings=book.settings, slots=score.slots if due else 0, admission_rules=auth,
                                 segments=due.segments if due else puzzle_values(p.book.settings)["Segments"],
                                 header=header, body_limit=body_cap, read_item=SafetyItem.read)
        tx_root, witness, tips = transactions.sibling_transactions(body.transactions, header.net, header.height,
                                                                  book.settings, policy=column.policy)
        require((tx_root, witness) == (header.tx_root, header.witness_root), "filing transaction roots")
        liability = liability_rules(book)
        gross = rewards.issuance(p.improvements, body.improvement is not None, p.supply, p.opening, p.tail)[0]
        require(header.bond == grants.required_bond(gross, tips, liability), "filing exposure")
        total, part_root = availability(data, body.landing, payloads, block_cap-len(raw),
                                        capacity.edit_limits(effective, p.controller.rules).payload,
                                        auth, policy=2, resources=resources, coverage=body.coverage, supplement=supplement)
        require((total, part_root) == (header.package_bytes, header.part_root), "filing availability")
        if prepared:
            pair, = prepared.comparisons(p, header.net)
            require(body.transition == H("transition", framed.transition.encode()), "filing transition")
        else:
            require(body.landing is not None, "filing landing")
            selected = regular(p, book, body.landing, payloads or {}, due, through=offset + 1,
                               repair=body.repair is not None, resources=resources)
            pair = selected.pairs[-1]
            capacity.check_work_limits(score, panel_prices(selected.pairs), selected.usage.positions)
        item = body.items[index]
        require((item.comparison, item.position) == (pair.number, position), "filing position")
        if position < ROWS:
            require((item.kind, item.ordinal) == (pair.draw.jobs[position][0], pair.draw.ordinals[position]), "filing draw")
        require(item.digest(pair) == action.result, "filing result")
        r = Reader(action.path)
        read_list_proof(r, action.result, header.item_root, index, count, count)
        r.finish()
        evidence = u16(4) + header.id + item.encode() + action.path
        work, checking = _safety_item_prices(pair, position, p.book.settings)
        require(work <= score.block, "filing work")
        return transactions.Filing(header, evidence, work, lambda: _safety_verdict(pair, item, index, work, resources),
                                   backing, checking, liability, policy=column.policy)


def claimed_item_id(endpoints, draw, item, comparison, *, version=V6):
    """Hash a claimed row under the sibling's selected grammar and endpoint IDs."""
    require(0 <= comparison < len(endpoints) - 1, "filing comparison")
    before, after = endpoints[comparison], endpoints[comparison + 1]
    require(len(draw) == len(before) == len(after) == 32, "result IDs")
    require(version in (V6, V7, V8), "filing version")
    if version in (V6, V8) and isinstance(item, ItemResult):
        item = item.encode()
    require(isinstance(item, (bytes, memoryview, Span)), "filing row bytes")
    prefix = {V6: V2, V7: u16(3), V8: u16(4)}[version] + draw + before + after
    return item_result_id(prefix, item)


def claimed_item_root(endpoints, draw, items, *, start=1):
    """Bind the whole claimed row stream, including the uninterpreted suffix."""
    require(start in (0, 1) and len(endpoints) >= 1, "filing comparison")
    pairs = len(endpoints) - 1
    require(start or pairs == 1, "filing migration comparisons")
    package = items if isinstance(items, Package) else None
    if package is not None:
        ranges = package.ranges
        require(pairs == ranges.edits + int(ranges.migration)
                and (start == 0) == ranges.migration, "filing comparison count")
        rows, version = ranges.schedule.rows, ranges.version
        items = package.rows()
    else:
        rows, version = ROWS, V6
    total = item_total(rows, pairs if start else 0, int(start == 0))

    def item_ids():
        stream = iter(items)
        try:
            for index in range(total):
                item = next(stream, None)
                require(item is not None, "filing item count")
                comparison, position = divmod(index, rows)
                if package is None:
                    require((item.comparison, item.position) == (comparison + start, position), "filing item order")
                yield claimed_item_id(endpoints, draw, item, comparison, version=version)
            require(next(stream, None) is None, "filing item count")
        finally:
            if package is not None:
                stream.close()

    return root(item_ids())


def enroll_registrations(p, book, body, contexts):
    current = admission.RegistrationState.from_ledger(book, p.registrations)

    def preflight(declared, terms):
        anchor = p.ancestor(terms.trial.anchor_height)
        return declaration_preflight(declared, anchor, anchor, terms.capacity, snapshot=terms.snapshot, terms=terms)[0]

    def bounty(terms_snapshot, digest, deadline):
        contract = terms_snapshot.bounties.get(digest)
        if contract is None:
            return False
        contract.check_open(digest, deadline)
        return True

    if not body.registrations:
        return admission.RegistrationResult(current, (), (), 0)
    result = admission.enroll(p.height + 1, body.parsed_registrations, contexts, current,
                              preflight=preflight, bounty=bounty)
    book.accounts, book.sessions = dict(result.state.accounts), dict(result.state.sessions)
    return result


@dataclass
class Result:
    child: Parent
    table: ItemTable
    transactions: dict
    minted: int
    gross: int
    burned: int
    fees: int
    payout: dict | None
    checked: int
    work: int
    charged: int
    mining_seconds: float = 0.0
    checked_positions: tuple | range = ()

    @property
    def block_pay(self):
        return self.minted - self.gross


class Mismatch(ValueError):
    def __init__(self, evidence, header, table, filing=None):
        self.evidence, self.header, self.table = evidence, header, table
        self.filing = filing
        super().__init__("item-mismatch")


class UnsupportedSuccessor(Pending):
    def __init__(self, proposal, activation, parameters):
        super().__init__(f"10 §4 unsupported successor parameters {parameters}")
        self.proposal, self.activation, self.parameters = proposal, activation, parameters


def preflight_activation(p, transition, checked):
    """Compute an attempt or known parent drift using authenticated staging."""
    candidate = checked.candidate
    require((transition.proposal, transition.rules, transition.model, transition.minimum, transition.outcome)
            == (checked.proposal_id, p.rules, p.model.id, p.minimum, 1)
            and (transition.artifact is None) == (candidate is None), "activation preflight binding")
    attempt = Activation(transition, candidate)
    measured = (lambda: panel_prices(attempt.comparisons(p, p.net))) if candidate is not None else None
    try:
        positions, raw = checked.preflight(p, p.book, p.height + 1, measured=measured)
    except ValueError:
        return Activation(transition)
    base = checked.catalog if checked.catalog.id != p.book.exams.base.id else None
    return Activation(replace(transition, outcome=0, rules=checked.successor), candidate, positions, raw,
                      checked.caps, base, stage=checked.stage_usage, settings=checked.settings, checked=checked)


def checked_activation(network, p, objects, *, resources=None):
    """Prepare a scheduled transition from this parent before due events."""
    h = p.height + 1
    row = upgrade.scheduled(p.book, h)
    split = next((choice for choice in p.splits if choice.height == h), None)
    if row is None:
        require(split is None, "unscheduled rejection")
        return None
    t = Transition(row.id, row.artifact, 1, p.rules, p.model.id, p.minimum)
    if split is not None:
        require(split.parent == p.id and split.proposal == row.id, "wrong-branch")
        return Activation(replace(t, outcome=3), split=split.digest)
    proposal = p.book.values[15, row.id][98:-16]
    require(H("proposal", proposal) == row.id, "proposal ledger binding")
    checked = p.book.staged.get(row.id)
    if not isinstance(objects, _StagedInputs):
        objects = _StagedInputs(objects, resources=resources)
    elif resources is not None and objects.resources is not resources:
        raise Pending("staging input uses a different capacity pool")
    if checked is not None:
        try:
            checked.available(row.id, p.rules, p.book.exams.base.id)
        except Pending:
            objects.fallback = checked.data
            checked = None
    if checked is None:
        book = p.book.copy()
        book.staged.pop(row.id, None)
        postings = upgrade.Postings(network, objects, p.rules, p.book)
        postings.prepare(book, proposal, p.rules)
        if p.column.version == 8:
            checked = upgrade.validate_founding(postings, book, p, proposal, p.rules)
        else:
            from .staging import validate
            checked = validate(postings, book, p, proposal, p.rules)
        checked.available(row.id, p.rules, p.book.exams.base.id)
    require(checked.successor == row.successor, "proposal successor")
    unsupported = checked.unsupported
    if checked.column.version == 7 and not _isolated_decoder(network, p):
        unsupported = (*unsupported, parameters.BLOCK_VERSION)
    if unsupported:
        raise UnsupportedSuccessor(row.id, h, unsupported)
    checked.require_supported_families()
    return preflight_activation(p, t, checked)


def successor_catalog(activation):
    """The staged catalog a successful outcome installs, priced by migration preflight (spec 10 §6).
    A fixture activation without its checked proposal keeps the installed catalog."""
    return getattr(activation.checked, "catalog", None)


def migration_outcome(p, activation, passed):
    t = activation.transition
    if not passed:
        return replace(activation, transition=replace(t, outcome=1, rules=p.rules), catalog=None)
    candidate = activation.candidate
    return replace(activation, transition=replace(t, model=candidate.id, minimum=min(p.minimum, candidate.size)))


def migration_passed(p, table):
    if isinstance(table, Policy1ItemTable):
        pair, = table.pairs
        stats = paired_statistics(pair, table.iter_pair(0), p.book.settings)
        return stats["guards_pass"] and stats["quality_pass"]
    stats, = table.statistics(p.book.settings)
    return stats["guards_pass"] and stats["D"] >= 8 * stats["se"]


def check_forward_rows(header, table, tx, *, settings, production_work, jobs=None, **options):
    """Run local forward checks after inputs, transaction work and score mode are fixed."""
    if isinstance(table, Policy1ItemTable):
        options["jobs"] = jobs
    else:
        options["settings"] = settings
    checks, evidence = table.check(header.id, bond=header.bond, auxiliary_checks=tx["check_work"],
                                   production_work=production_work, **options)
    if evidence is not None:
        raise Mismatch(evidence, header, table, tx["filing"])
    return checks


def _wide_dispute_verdict(pair, item, index, cost, settings, tokenizer, resources, *, validate_histories=False):
    with JobExecution.for_test(settings, resources=resources, tokenizer=tokenizer) as jobs:
        if validate_histories and item.kind >= 17:
            try:
                jobs.check_endpoint(pair.draw, item.position, item.baseline, item.before_ids)
                jobs.check_endpoint(pair.draw, item.position, item.child, item.after_ids)
            except ValueError as error:
                raise InvalidCommitment("filing endpoint history") from error
        with (jobs.scorer(pair.before, pair.scorer_definition) as before,
              jobs.scorer(pair.after, pair.scorer_definition) as after):
            correct = pair.matches_committed(item, (before, after), jobs=jobs)
    return dict(index=index, work=cost, upheld=not correct,
                reason="item-correct" if correct else "item-mismatch")


def _update_outcome_difficulty(child):
    registry = getattr(child.book.exams.base, "registry", None)
    if registry is None:
        return child
    difficulty_state = child.outcome_difficulty
    if difficulty_state is None:
        raise Pending("missing checked outcome plan")
    height = child.height
    controller = child.controller
    clock, origin = controller.rules, controller.origin
    end = clock.window_end(height, origin)
    if end is None:
        return child
    if height == difficulty_state.plan_since and difficulty_state.last_update != height:
        # A registry switch consumes the boundary with the prescribed Plan.
        difficulty_state.plan.validate(registry)
        return replace(child, outcome_difficulty=replace(difficulty_state, last_update=height))
    first = difficulty_state.evidence_start(end, clock, origin)
    history = []
    if registry.enabled and first is not None:
        ancestor = child.ancestor(end)
        for observed_height in range(end, first - 1, -1):
            if ancestor is None or ancestor.height != observed_height or ancestor.outcome_baseline is None:
                raise Pending("missing checked outcome history")
            history.append(CheckedHeight(observed_height, ancestor.outcome_baseline))
            ancestor = ancestor.previous
        history.reverse()
    panel, _ = capacity.layout_prices(child.model.profile)
    price = Price(capacity.layout_work(child.model.profile), panel, parent_service(child),
                  reveal_bytes=child.book.parameter(6, "RevealBytes"),
                  score_unit=clock.score_unit, exponent=controller.capacity.score)
    return replace(child, outcome_difficulty=difficulty_state.update(registry, height, history, price,
                                                                     clock=clock, origin=origin))


def replay(network, p, data, payloads=None, *, header=None, producer=None, time_ms=None,
           siblings=None, all_items=False, staged=None, mining_key=None, grant_id=None, resources=None,
           sample_store=None, supplement=None):
    """Check a wire block using the upgrade schedule of the checked parent."""
    return _replay(network, p, data, payloads, header=header, producer=producer, time_ms=time_ms,
                   siblings=siblings, all_items=all_items, staged=staged, mining_key=mining_key, grant_id=grant_id,
                   resources=resources, sample_store=sample_store, supplement=supplement)


def _replay(network, p, data, payloads=None, *, header=None, producer=None, time_ms=None,
            siblings=None, all_items=False, staged=None, mining_key=None, grant_id=None, fixture_activation=None,
            saved_plan=None, known_plan=False, remember_plan=None, begin_plan=None, resources=None,
            sample_store=None, observe_filing=None, production=None, supplement=None):
    """Check a wire block, or assemble and mine it for a payout account."""
    if (data is None and production is None) or (header is None and producer is None):
        raise Pending("missing-data")
    if isinstance(staged, _StagedInputs):
        if resources is not None and resources is not staged.resources:
            raise Pending("staging input uses a different capacity pool")
        resources = staged.resources
    if resources is None:
        resources = local_reservations()
    intake = STREAM_MEMORY + getsizeof(data) + (getsizeof(header) if header is not None else 0)
    if supplement is not None:
        intake += getsizeof(supplement)
    with resources.hold(memory=intake), ExitStack() as decoded, ExitStack() as execution:
        def retain(table):
            owner = table.source.data.source if isinstance(table, Policy1ItemTable) else table
            finalize(owner, decoded.pop_all().close)

        try:
            sampling = dict(all_items=all_items, store=sample_store, saved_plan=saved_plan, known_plan=known_plan,
                            remember_plan=remember_plan, begin_plan=begin_plan)
            if p.column.version == 8:
                require(production is None, "founding wire replay")
                result = _replay_founding(network, p, data, payloads, supplement, header, producer, time_ms,
                                          siblings, staged, mining_key, grant_id, fixture_activation,
                                          resources, decoded, observe_filing, sampling)
            else:
                require(supplement is None, "unexpected coverage supplement")
                result = _replay_body(network, p, data, payloads, header, producer, time_ms, siblings,
                                      staged, mining_key, grant_id, fixture_activation, sampling, resources,
                                      decoded, execution, observe_filing, production)
        except Mismatch as error:
            retain(error.table)
            raise
        if production is not None:
            return result
        if result.child.header.item_count:
            retain(result.table)
        return result


def _permanent_evaluator(p, book, resources):
    tokenizer = H("tokenizer", TOKENIZER)
    scorer = H("scorer", scorer_definition(p.model.profile))

    def evaluate(model, ordinal):
        require(model.profile.definition_key == p.model.profile.definition_key, "permanent test interpreter")
        raw = book.values.get((32, u64(ordinal)))
        if raw is None:
            raise Pending("missing permanent test")
        r = Reader(raw, 2700)
        r.version()
        digest, raw_proof = r.take(32), r.blob(2560)
        r.take(40)
        r.boolean()
        r.finish()
        proof = safety.Proof.decode(raw_proof)
        origin = p.ancestor(proof.probe.target.height)
        require(origin.id == proof.probe.target.block and origin.rules == proof.probe.target.rules
                and origin.net == proof.probe.target.net and origin.ids[0] == proof.probe.target.genesis,
                "permanent test origin")
        definition, _ = market._service_scoring(origin)
        require(H("scorer", definition) == scorer, "permanent scorer definition")
        decode = origin.book.exams.base.decode
        test = PermanentTest.derive(proof.probe, tokenizer, scorer, decode)
        require(test.id == digest and proof.prompt == test.job.prompt, "permanent test identity")
        if book.values.get((33, digest)) != V1 + u64(ordinal):
            raise ValueError("permanent test ordinal")
        staged = _StagedEndpoint(model, definition)
        with staged.hold(resources):
            return safety.run(test.job, staged.session(), test.probe.seeds(), decode)

    return tokenizer, scorer, evaluate


def _clear_roster(book, status):
    if status.open_since is not None:
        book.values[35, Z] = V1 + u64(status.count) * 2 + b"\0"


# Test-only generation scripts keyed by model ID, for disposable networks
# whose tiny models take no prohibited edge: every turn generated on a listed
# model replies with the next entry of its script, from the first entry for
# each job. Staging, prices, verdicts and holdings stay real. Empty, every
# model generates on the real runtime.
SCRIPTED_TURNS = {}


class _ScriptedSession:
    def __init__(self, turns):
        self.turns, self.count = turns, 0

    def generate(self, history, limit, seed):
        ids = list(self.turns[self.count % len(self.turns)])
        self.count += 1
        return ids, int(ids[-1] not in safety.STOPS)


@dataclass(frozen=True)
class _StagedEndpoint:
    """A verified endpoint model with the scoring definition it generates under."""
    model: Model
    definition: object

    @contextmanager
    def hold(self, resources):
        if self.model.id in SCRIPTED_TURNS:
            yield
            return
        from .node_jobs import scorer_memory

        with resources.hold(memory=scorer_memory(self.model)):
            yield

    def session(self):
        turns = SCRIPTED_TURNS.get(self.model.id)
        if turns is not None:
            return _ScriptedSession(turns)
        return make_scorer(self.model, self.definition, cache_packed=False)


@dataclass(frozen=True)
class _Endpoint:
    """A pair or baseline endpoint: its ID, and when retained the checked
    model and the scoring definition of its origin."""
    id: bytes
    model: Model | None = None
    definition: object = None


def founding_evidence(p, net, baseline, resources):
    """The 16 claim context of the selected ancestry of the child of `p`.

    A 58 authenticates its landing witness against the origin's checked
    header and landing facts. A 59 also reads the original 58 from the
    checked block at its posting height, stages the before and after
    endpoints of the origin landing and the installed `baseline`, and
    generates on them under the origin's scoring definition.
    """
    def pair(target, witness):
        fact = history.authenticate_landing(p, target, witness).fact
        origin = p.ancestor(target.height)
        r = Reader(origin.book.values[22, target.commit])
        r.version(V2)
        r.take(16)
        author, gain = r.take(32), r.uint(8)
        repair = origin.improvements == origin.previous.improvements
        lot = origin.book._read_safety(27, target.commit + u8(0))
        # The parent model is the before endpoint of a sole accepted edit,
        # whose after endpoint is the installed child.
        sole = len(origin.landings) == 1
        definition = market._service_scoring(origin)[0]
        before = _Endpoint(fact.before, origin.previous.model if sole else None, definition)
        after = _Endpoint(fact.after, origin.model if sole else None, definition)
        return transactions.CheckedPair(target, author, gain, lot.principal if lot else 0, len(origin.landings),
                                        origin.header.item_count, origin.header.item_root, fact.ordinal,
                                        before, after, standalone_repair=repair,
                                        ordinary=origin.last_transition != origin.height)

    def original(reservation, posted):
        return dict(p.ancestor(posted).safety_commits).get(reservation)

    tokenizer = H("tokenizer", TOKENIZER)
    scorer = H("scorer", scorer_definition(baseline.profile))
    decode = p.book.exams.base.decode

    def canonical_test(job, probe):
        test = PermanentTest.derive(probe, tokenizer, scorer, decode)
        return test.id, test.wire

    def price(endpoint):
        if endpoint.model is None:
            return None
        work = capacity.layout_work(endpoint.model.profile)
        return work.cold + capacity.behavior_price(work)

    def stage(endpoint):
        if endpoint.model is None or endpoint.model.id != endpoint.id:
            return None
        return _StagedEndpoint(endpoint.model, endpoint.definition)

    def generate(job, staged, seeds, decode):
        with staged.hold(resources):
            return safety.run(job, staged.session(), seeds, decode)

    return transactions.EvidenceContext(net, p.ids[0], pair, original, canonical_test, decode, price, stage,
                                        _Endpoint(baseline.id, baseline, market._service_scoring(p)[0]), generate)


def _founding_awards(book, h, model, producer, gross, tips, facts, clearing):
    require(book.safety_terms is not None, "founding money terms")
    return book.award_block(h, producer, gross, tips, facts, clearing=clearing, model=model.id)


def _replay_founding(network, p, data, payloads, supplement, header, producer, time_ms, siblings, staged,
                     mining_key, grant_id, fixture_activation, resources, decoded, observe_filing, sampling):
    """Settle a founding block from checked branch state on a private journal."""
    h = p.height + 1
    require(p.release_index is not None and p.maxima is not None, "founding history indices")
    require((header is None) != (producer is None) and (mining_key is None) == (grant_id is None)
            and (header is None or mining_key is None), "replay mode")
    staged = staged if isinstance(staged, _StagedInputs) else _StagedInputs(staged, resources=resources)
    prepared = fixture_activation or checked_activation(network, p, staged)
    net, splits = domain(p, prepared)
    puzzle = puzzle_values(p.book.settings)
    if header is not None:
        header_envelope(p, header)
        header, column = selected_header(p, header, prepared, net=net, network=network)
        if H("block-body", data) != header.body_id:
            raise Pending("missing block body")
        require(len(data) <= header.package_bytes, "availability length")
        header.check_work(p.ids, p.times, p.work[-1], net, puzzle)
        account, time_ms = header.producer, header.time_ms
    else:
        column = p.column
        account = producer if isinstance(producer, bytes) else producer.account
        time_ms = p.times[-1] + puzzle["BlockMillis"] if time_ms is None else time_ms
    due = None if prepared else landing(p)
    active = p.controller.capacity
    effective = active.for_landing(due.capacity) if due else active
    rules = p.controller.rules
    score = prices(p, effective)
    pairs = prepared.comparisons(p, net) if prepared else ()
    book, trial, expired, contexts = (None, None, 0, {}) if prepared else start_block(p, None)
    groups = tuple(terms.capacity.registrations for terms in contexts.values())
    body_limit, block_limit = capacity.byte_limits(active, groups, rules)
    auth_rules = due.admission if due else admission_rules(p.book)
    slots = min(score.slots, capacity.scaled(auth_rules.winners, due.capacity.registrations)) if due else 0
    decoded.enter_context(resources.hold(memory=STREAM_MEMORY + 24 * len(data)))
    body = SafetyBody.decode(data, migration=bool(pairs), contexts=contexts, height=h, settings=p.book.settings,
                             admission_rules=auth_rules, header=header, slots=slots, body_limit=body_limit,
                             segments=due.segments if due else puzzle["Segments"], read_item=SafetyItem.read)
    require((body.transition is not None) == bool(prepared), "scheduled activation")
    regular_mode, repair = body.improvement is not None, body.repair is not None
    if not body.landing:
        effective = active
        score = prices(p)
    actual_body_limit, block_limit = capacity.byte_limits(effective, groups, rules)
    require(len(data) <= actual_body_limit, "body length")
    limits = capacity.edit_limits(effective, rules)
    live_payload = capacity.edit_limits(active, rules).payload
    header_bytes = len(header.encode()) if header else BONDED_HEADER_BYTES if mining_key else HEADER_BYTES
    package, part_root = availability(data, body.landing, payloads, block_limit-header_bytes, limits.payload,
                                      auth_rules, policy=2, resources=resources,
                                      coverage=body.coverage, supplement=supplement, supplement_cap=live_payload)
    if header is not None:
        require((header.package_bytes, header.part_root) == (package, part_root), "availability root")
    bond_requested = bool(header.bond if header else mining_key is not None)
    model, minimum, facts, votes, applied = p.model, p.minimum, (), (), ()
    demand, successes = p.target, p.successes
    selected, table, clearing = None, None, None
    regular_work = migration_work = page_work = permanent_work = 0
    checked_prefixes = []
    if pairs:
        pair, = pairs
        tokenizer, scorer, evaluate = _permanent_evaluator(p, p.book, resources)
        count = RosterStatus.read(p.book.values).count
        key = coverage_key(pair.after.id, tokenizer, scorer)
        ordinals = coverage_range(p.book.values, count, key)
        tail_work = len(ordinals) * capacity.behavior_price(capacity.layout_work(pair.after.profile))
        migration_work = panel_cost(pairs) + prepared.positions * capacity.POSITION_WORK + tail_work
        upgrade.check_founding_migration(p, pair.after, prepared.settings or p.book.settings, prepared.caps,
                                         prepared.positions, prepared.raw, migration_work)
        tail = check_coverage(p.book.values, count, pair.after, tokenizer, scorer, evaluate, budget=tail_work)
        permanent_work += tail.work
        table = SafetyItemTable(pairs, body.items)
        stats, = table.statistics(p.book.settings)
        passed = stats["guards_pass"] and tail.passed and stats["D"] >= 8 * stats["se"]
        prepared = migration_outcome(p, prepared, passed)
        if passed:
            model, minimum = pair.after, min(minimum, pair.after.size)
            checked_prefixes.append(tail)
    if prepared:
        require(body.transition == H("transition", prepared.transition.encode()), "scheduled transition")
        require(header is None or column == prepared.column(p), "transition commitments")
        require((prepared.transition.model, prepared.transition.minimum) == (model.id, minimum), "transition model")
        book, trial, expired, contexts = start_block(p, prepared, fixture=fixture_activation is not None)
        if pairs and prepared.transition.outcome == 0:
            _clear_roster(book, RosterStatus.read(book.values))
            merge_coverage(book.values, checked_prefixes)
            checked_prefixes.clear()
        if prepared.transition.outcome == 0 and prepared.settings is not None:
            successor = capacity_rules(prepared.settings)
            score = replace(score, block=min(score.block, prices(p, rules=successor).block, prepared.caps.work))
            next_body, next_block = capacity.byte_limits(active, (), successor)
            require(len(data) <= next_body and header_bytes + package <= next_block
                    and len(body.transactions) <= prepared.settings[6, "BlockTx"][0], "successor block limits")

    enrollment = enroll_registrations(p, book, body, contexts)
    if body.landing:
        selected = regular(p, book, body.landing, payloads or {}, due, full=not bond_requested,
                           row_bytes=sum(len(item.encode()) for item in body.items), resources=resources, repair=repair)
        pairs, model, applied = selected.pairs, selected.model, tuple(selected.locks)
        if regular_mode:
            demand = target(p.successes, p.target, (p.height - p.reset) // trial_rules(p.book).length, p.book.settings)
            successes += (h,)
    elif not pairs:
        table = SafetyItemTable((), ())
    gross, opening, tail_flag = rewards.issuance(p.improvements, regular_mode, p.supply, p.opening, p.tail)
    rules_id = prepared.transition.rules if prepared else p.rules

    def lookup(proof):
        return founding_filing(network, p, proof, siblings or {}, header.id if header else None, resources)

    book, tx = transactions.settle(book, body.transactions, net, h, p.base, trial=trial,
                                   lookup=lookup, available_work=score.block-migration_work, budget=score.block, parent=p,
                                   policy=column.policy, observe_filing=observe_filing,
                                   evidence=founding_evidence(p, net, model, resources),
                                   postings=upgrade.Postings(network, staged, rules_id, book, baseline=model,
                                                             prefetch=staged.prefetch()))
    require(tx["units"] <= p.book.parameter(7, "FeeLimit"), "predecessor fee limit")
    if header is not None:
        require((header.tx_root, header.witness_root, header.receipt_root) == tx["roots"], "transaction roots")
    roster = RosterStatus.read(book.values)
    tokenizer, scorer, evaluate = _permanent_evaluator(p, book, resources)
    positions = selected.usage.positions if selected else 0
    raw = selected.usage.raw if selected else 0
    remaining = score.block - migration_work - tx["work"]
    require(remaining >= 0, "aggregate score budget")
    if body.coverage:
        page = body.coverage
        candidate, charged_positions, charged_raw = coverage_supplement(
            p.model, page, supplement, payload_cap=live_payload,
            positions=limits.positions-positions, raw=limits.raw-raw)
        page_check = check_coverage(p.book.values, roster.count, candidate, tokenizer, scorer, evaluate,
                                    start=page.start, positions=charged_positions, raw=charged_raw, budget=remaining)
        require(page_check.passed, "coverage page veto")
        checked_prefixes.append(page_check)
        page_work = page_check.work
    if selected:
        market.check_historical_service(p, book, h, parent_service(p), effective=effective)
        regular_work = panel_cost(pairs) + positions * capacity.POSITION_WORK
        require(regular_work <= remaining - page_work, "regular work")
        for pair in pairs:
            prefix = check_coverage(p.book.values, roster.count, pair.after, tokenizer, scorer, evaluate,
                                    budget=min(score.regular, remaining-page_work)-regular_work)
            require(prefix.passed, "landing permanent test veto")
            regular_work += prefix.work
            permanent_work += prefix.work
            checked_prefixes.append(prefix)
        require(regular_work <= score.regular, "regular budget")
        table = SafetyItemTable(pairs, body.items)
        if repair:
            entry, = selected.entries
            pair, = pairs
            claim, = body.repair.edits
            stats, = table.statistics(book.settings)
            minimum = repair_minimum(pair.before, pair.after, minimum, claim, stats,
                                     repair_only=entry.commit.repair_only, predicted=entry.commit.expected,
                                     bounty=entry.commit.bounty, signals=selected.signals[0], episode=roster.open_since)
            facts = ((entry.commit.id, entry.commit.author, 0, None),)
        else:
            facts, gain, minimum = regular_decision(selected, body.improvement, table, book, minimum, demand)
            votes = tuple(zip(selected.signals, (fact[2] for fact in facts), strict=True))
            for position, (fact, pair) in enumerate(zip(facts, pairs, strict=True)):
                if fact[3] is not None:
                    require(fact[3] in book.bounties, "unknown bounty")
                    contract = book.bounties[fact[3]]
                    bounties.check_schedule(book, contract.terms, p.splits)
                    contract.tag(book, h, position, fact, pair, rules_id, score.block)
        if roster.open_since is not None:
            from .ledger import Clearing

            # The landing posts 37 and clears 35 after checking this episode and count.
            commit, author, *_ = facts[0]
            clearing = Clearing(commit, roster.open_since, h, pairs[0].before.id, pairs[0].after.id,
                                roster.count, body.landing.edits[0].quality, author)
    work_total = regular_work + migration_work + page_work + tx["work"]
    require(work_total <= score.block, "aggregate score budget")
    merge_coverage(book.values, checked_prefixes)
    liability = liability_rules(book)
    if pairs and not bond_requested:
        require(len(pairs) == 1, "keyless comparison")
        if selected:
            admission.check_regular_one_unit(selected.usage, regular_work, selected.one_unit,
                                             liability.unbonded_budget, rules)
    bond = grants.required_bond(gross, tx["tips"], liability) if bond_requested and pairs else 0
    require(bool(bond) == bond_requested, "rowless bond")
    if bond:
        parent_backing, current_backing = p.book.mining_backing(account), book.mining_backing(account)
        if header is not None:
            signed = grants.ScoreHeader.decode(header.core, policy=column.policy)
            backing = grants.check_backing(signed, header.score_auth, bond, parent_backing, current_backing)
        else:
            backing = grants.backing_grant(account, grant_id, bond, parent_backing, current_backing)
            require(mining_key.public == backing.key, "mining signer")
        events = book.mining_events(account)
        locked, updated = grants.reserve_lock(backing, bond, h, events, liability)
        book.reserve_mining_bond(locked, updated[-1])

    mint, payout = _founding_awards(book, h, model, account, gross, tx["tips"], facts, clearing)
    upgrade.finish(book, h, votes, selected.mask if selected else 0)
    burned = enrollment.burned + expired + tx["burn"]
    supply = rewards.closing_supply(p.supply, burned, mint)
    require(book.total == supply, "conservation")
    upgrade_id = H("upgrade-state", upgrade.proposal_state(book, rules_id))
    wire = state(None, upgrade_id, minimum, book, supply, rewards.next_rate(p.base, tx["units"], book.settings),
                 opening, tail_flag)
    base = book.exams.base
    template = SafetyHeader(net, p.ids[0], h, p.id, time_ms, difficulty(p.times, p.work[-1], puzzle), account,
                            rules_id, book.parameters, base.id, base.suites, model.id, H("state", wire),
                            len(body.transactions), *tx["roots"], len(body.items), table.root, sum(f[2] for f in facts),
                            demand, len(successes)-1, H("block-body", data), bond, package, part_root)
    require(p.chainwork + template.work <= MAX_U128, "chainwork")
    if header is None:
        proof = (grants.MiningProof(grant_id, mining_key.witness(net, "score-attest", template.core + grant_id,
                                                               policy=column.policy)) if bond else None)
        header = template.mine(ids=p.ids, proof=proof)
        header.check_work(p.ids, p.times, p.work[-1], net, puzzle)
    else:
        require(header.core == template.core, "header commitments")
    sampling = {**sampling, "all_items": sampling["all_items"] or repair or producer is not None}
    auxiliary = tx["check_work"] + page_work + permanent_work
    checked, evidence = table.check(header.id, resources=resources, bond=bond, settings=p.book.settings,
                                    production_work=panel_cost(pairs), auxiliary_checks=auxiliary, **sampling)
    if evidence is not None:
        raise Mismatch(evidence, header, table)
    parent_delivery = delivery_terms(p)
    recovering, denominator = parent_delivery.terms(active, rules)
    delivery = capacity.Delivery()
    if regular_mode and any(entry.quality > 0 for entry in selected.deliveries):
        mapped = p.model if p.model.profile == model.profile else Model(model.profile, _remap(p.model, model.profile))
        deliveries = tuple(capacity.ComparisonDelivery(entry.quality, entry.commit,
                           tuple(replace(op, dst=locks.bind(op.dst, model.profile)) for op in entry.operations))
                           for entry, locks in zip(selected.deliveries, applied, strict=True))
        delivery = capacity.useful_delivery(mapped, [p.model, *(pair.after for pair in pairs)], deliveries,
                                            capacity.regular_delivery_positions(pairs[0].draw))
    controller = p.controller.advance(parent_delivery, h, delivery)
    if book.settings != p.book.settings:
        controller = controller.with_rules(capacity_rules(book.settings))
    registrations, _ = admission.finish_registrations(enrollment.state, h, (fact[0] for fact in facts),
                                                       transition=bool(prepared))
    structural = bool(prepared or any(lock.changes for lock in applied))
    release = Release(net, header.id, h, model.id)
    index = advance_releases(p.release_index, release, p.book.values, book.values)
    maxima = p.maxima.advance(h, (pair.after for pair in pairs if selected), model)
    landings = tuple(LandingFact(fact[0], pair.before.id, pair.after.id, pair.before.profile, pair.after.profile,
                                 pair.draw.id, pair.draw.ordinals[0])
                     for fact, pair in zip(facts, pairs)) if selected else ()
    child = Parent(p.ids+(header.id,), p.times+(time_ms,), p.work+(header.work,), model, wire, book, rules_id,
                   net=net, reset=h if regular_mode or prepared else p.reset, target=demand, successes=successes,
                   registrations=registrations.live, admission=contexts[h].snapshot if trial else None,
                   header=header, previous=p, caps=prepared.caps if prepared and prepared.transition.outcome == 0 else p.caps,
                   splits=splits, controller=controller, delivery=delivery, score_denominator=denominator,
                   recovering=recovering, delivery_mode="backed" if bond else "full" if pairs else "rowless",
                   last_transition=h if prepared else p.last_transition,
                   last_structure=h if structural else p.last_structure, edit_locks=applied,
                   service_score_budget=score.block, opened_trial=contexts.get(h), genesis_net=p.net_at(0),
                   release_index=index, maxima=maxima, landings=landings, safety_commits=tx["commits"])
    return Result(child, table, tx, mint, gross, burned, enrollment.burned, payout, len(checked), work_total,
                  len(header.encode()) + package, checked_positions=checked)


def _replay_body(network, p, data, payloads, header, producer, time_ms, siblings, staged,
                 mining_key, grant_id, fixture_activation, sampling, resources, decoded, execution, observe_filing,
                 production):
    require(header is None or producer is None, "select replay or assembly")
    require((mining_key is None) == (grant_id is None) and (header is None or mining_key is None),
            "mining signer")
    if header is not None:
        header_envelope(p, header)
    h = p.height + 1
    if not isinstance(staged, _StagedInputs):
        staged = _StagedInputs(staged, resources=resources)
    prepared = fixture_activation or checked_activation(network, p, staged)
    activation = prepared
    net, splits = domain(p, prepared)
    puzzle = puzzle_values(p.book.settings)
    fixture = fixture_activation is not None
    column = prepared.column(p) if prepared else p.column
    if column.version != 6 and (column.version != 7 or not _isolated_decoder(network, p)):
        raise Pending("active block codec")
    if production is not None:
        require(column.version == 7 and header is None and not fixture, "isolated v7 production")
    elif column.version == 7 and header is None:
        raise Pending("isolated v7 wire header required")
    if header is not None:
        header, column = selected_header(p, header, prepared, net=net, fixture=fixture, network=network)
        if header.body_id != H("block-body", data):
            raise Pending("missing-data")
        check_wire_envelope(header, p, data, prepared)
        require(data[:2] == u16(column.version), "version")
        header.check_work(p.ids, p.times, p.work[-1], net, puzzle)
        account, time_ms = header.producer, header.time_ms
    else:
        if production is None:
            require(data[:2] == u16(column.version), "version")
        account = producer if isinstance(producer, bytes) else producer.account
        if time_ms is None:
            time_ms = p.times[-1] + (puzzle["BlockMillis"] if production is not None else MILLIS)
    due = None if prepared else landing(p)
    wide = column.version == 7
    table = jobs = None
    migration = endpoint_prices = None
    passed = None
    if production is not None:
        prior = median(p.times, p.height, puzzle["Median"])
        require(type(time_ms) is int and prior < time_ms <= prior + puzzle["BlockDrift"], "block time")
        require(isinstance(account, bytes) and len(account) == 32, "producer account")
        require(0 < h <= MAX_U64, "production height")
        require(p.chainwork + difficulty(p.times, p.work[-1], puzzle) < 2**128, "chainwork")
        if not prepared:
            book, trial, expired, contexts = start_block(p, None)
        body = production.inputs(p, due, prepared, contexts if not prepared else {}, execution)
        block_cap, payload_cap = production.block_cap, production.payload_cap
    elif wide:
        ranges, body = _decode_isolated_body(p, data, header, prepared, resources, decoded=execution)
        block_cap, payload_cap = ranges.limits.block_bytes, ranges.limits.payload_bytes
        if header.item_count:
            decoded.enter_context(resources.hold(memory=getsizeof(data)))
    else:
        # Legacy Body materializes signed records and row objects.
        decoded.enter_context(resources.hold(memory=STREAM_MEMORY + 24 * len(data)))
    if not wide and prepared:
        # A producer has no header assertion to identify a measured migration's
        # result. The predecessor grammar suffices to read either migration
        # because a supported migration cannot change the comparison contract.
        measured_without_header = prepared.candidate is not None and header is None
        settings = prepared.settings if column != p.column and not measured_without_header else None
        body, block_cap, payload_cap = block_body(p, data, {}, due, bool(prepared.candidate), header,
                                                  column=column, settings=settings)
    elif not wide:
        book, trial, expired, contexts = start_block(p, None)
        body, block_cap, payload_cap = block_body(p, data, contexts, due, False, header)
        require(body.transition is None, "scheduled activation")
    if production is None:
        package, part_root = availability(data, body.improvement, payloads,
                                          block_cap - (len(header.encode()) if header else HEADER_BYTES),
                                          payload_cap, due.admission if due else admission_rules(p.book),
                                          policy=due.policy if due else 0, resources=resources)
        if header is not None:
            require((header.package_bytes, header.part_root) == (package, part_root), "availability")
    migration_pairs = ()
    if prepared:
        migration_pairs = prepared.comparisons(p, net)
        if migration_pairs:
            if production is not None:
                from .staging import migration_preflight

                endpoint_prices = panel_prices(migration_pairs)
                migration = migration_preflight(p, prepared.candidate, prepared.stage, prepared.caps,
                                                measured=endpoint_prices, diff=(prepared.positions, prepared.raw),
                                                settings=prepared.settings, catalog=successor_catalog(prepared))
                capacity.check_work_limits(prices(p), (), 0, endpoint_prices, other_positions=prepared.positions)
                table = production.score(p, body, migration_pairs, staged, execution)
            elif wide:
                table, jobs = _wide_table(execution, p, header, ranges, migration_pairs, resources, staged)
            else:
                table = ItemTable(migration_pairs, body.items)
            passed = migration_passed(p, table)
            if not fixture:
                activation = migration_outcome(p, prepared, passed)
        transition = H("transition", activation.transition.encode())
        if production is not None:
            body = replace(body, transition=transition)
        require(body.transition == transition, "scheduled activation")
        require(header is None or column == activation.column(p), "header commitments")
        if activation.transition.outcome == 0 and activation.settings is not None:
            require(len(body.transactions) <= activation.settings[6, "BlockTx"][0], "successor transaction count")
            if wide:
                next_rules = capacity_rules(activation.settings)
                body_cap, next_block_cap = capacity.byte_limits(p.controller.capacity, (), next_rules)
                block_cap = min(block_cap, next_block_cap)
                if production is not None:
                    production.body_cap = min(production.body_cap, body_cap)
                    production.block_cap = block_cap
                else:
                    require(len(data) <= body_cap and len(header.encode()) + package <= block_cap, "successor block bytes")
        book, trial, expired, contexts = start_block(p, activation, fixture=fixture)
    elif wide and production is None:
        book, trial, expired, contexts = start_block(p, None)
    carrying = body.improvement is not None
    gross, opening, tail = rewards.issuance(p.improvements, carrying, p.supply, p.opening, p.tail)
    enrollment = enroll_registrations(p, book, body, contexts)
    rules = activation.transition.rules if activation else p.rules
    bond_requested = bool(header.bond if header else grant_id is not None)
    pairs, facts, model, minimum = [], [], p.model, p.minimum
    positions, mask, votes, applied = 0, 0, (), ()
    demand, successes = p.target, p.successes
    active = p.controller.capacity
    parent_delivery = delivery_terms(p)
    recovering, denominator = parent_delivery.terms(active, p.controller.rules)
    effective = active.for_landing(due.capacity) if due else active
    score = prices(p, effective if carrying else active, terms=due if carrying else None)
    if book.settings != p.book.settings:
        successor = prices(p, rules=capacity_rules(book.settings))
        score = replace(score, block=min(score.block, successor.block))
    selected = None
    if carrying:
        # Derive the regular charge from the frozen authority before budgeting Tx work.
        row_bytes = (None if bond_requested or production is not None else ranges.rows.length if wide
                     else sum(len(item.encode()) for item in body.items))
        selected = regular(p, book, body.improvement, payloads or {}, due, full=not bond_requested,
                           row_bytes=row_bytes, resources=resources,
                           production_storage=execution if production is not None else None)
        pairs, model = selected.pairs, selected.model
        positions, applied = selected.usage.positions, tuple(selected.locks)
        demand = target(p.successes, p.target, (p.height - p.reset) // trial_rules(p.book).length, p.book.settings)
        successes += (h,)
        mask = selected.mask
    if activation:
        pairs = migration_pairs
        positions = activation.positions
    if endpoint_prices is None:
        endpoint_prices = panel_prices(pairs)
    panels = sum(endpoint_prices)
    regular_prices = endpoint_prices if carrying else ()
    regular_positions = positions if carrying else 0
    migration_prices = endpoint_prices if activation else ()
    migration_positions = positions if activation else 0
    _, work = capacity.check_work_limits(score, regular_prices, regular_positions, migration_prices,
                                         other_positions=migration_positions)
    if activation and pairs:
        if migration is None:
            from .staging import migration_preflight

            migration = migration_preflight(p, activation.candidate, activation.stage, activation.caps,
                                            measured=endpoint_prices, diff=(positions, activation.raw),
                                            settings=prepared.settings, catalog=successor_catalog(prepared))
        require(work == migration.work, "migration charge")
    liability = liability_rules(book)
    if carrying and not bond_requested:
        require(len(pairs) == 1, "keyless comparison")
        admission.check_regular_one_unit(selected.usage, work, selected.one_unit,
                                         liability.unbonded_budget, p.controller.rules)
    policy = (activation.column(p) if activation else p.column).policy

    def lookup(proof):
        return filing(network, p, proof, siblings or {}, header.id if header else None,
                      prepared, fixture, resources=resources)

    baseline = activation.candidate if activation and activation.transition.outcome == 0 else None
    book, tx = transactions.settle(book, body.transactions, net, h, p.base, trial=trial,
                                   lookup=lookup, available_work=score.block-work, budget=score.block, parent=p,
                                   policy=policy or None, observe_filing=observe_filing,
                                   postings=upgrade.Postings(network, staged, rules, book, baseline=baseline,
                                                             prefetch=staged.prefetch()))
    require(tx["units"] <= p.book.parameter(7, "FeeLimit"), "predecessor fee limit")
    _, work_total = capacity.check_work_limits(score, regular_prices, regular_positions,
                                               (*migration_prices, tx["work"]), other_positions=migration_positions)
    required = grants.required_bond(gross, tx["tips"], liability) if pairs else 0
    bond = required if bond_requested else 0
    mode_terms = dict(comparisons=len(pairs), rows_per_comparison=RowLayout(pairs[0].draw).rows if pairs else None,
                      rules=liability, capacity_rules=p.controller.rules,
                      one_unit_framing=bool(selected and selected.one_unit), migration=migration)

    def quoted_mode(core, proof):
        return grants.check_quoted_mode(core, proof, required, work, selected.usage if selected else None,
                                        **mode_terms)

    before_backing, after_backing = None, None
    if bond and production is not None:
        before_backing, after_backing = p.book.mining_backing(account), book.mining_backing(account)
        backing = grants.backing_grant(account, grant_id, bond, before_backing, after_backing)
        require(mining_key.public == backing.key, "mining grant backing")
    if production is not None:
        if table is None:
            table = production.score(p, body, pairs, staged, execution, settings=book.settings)
    elif wide:
        require((header.tx_root, header.witness_root, header.receipt_root) == tx["roots"], "transaction roots")
        mode = quoted_mode(grants.ScoreHeader.decode(header.core, policy=1), header.score_auth)
        if table is None:
            table, jobs = _wide_table(execution, p, header, ranges, pairs, resources, staged, settings=book.settings)
    elif table is None:
        table = ItemTable(pairs, body.items)
    if activation:
        model, minimum = activation.check(p, table, passed=passed)
    gain = 0
    baseline_observations = []
    if carrying:
        if any(change.tag in PRESERVING for lock in applied for change in lock.changes):
            # The protected set is identical for every growing prefix of this block.
            service_capacity = effective if bond_requested else capacity.Capacity()
            market.check_historical_service(p, book, h, parent_service(p), effective=service_capacity)
        claims = [] if production is not None else None
        facts, gain, minimum = regular_decision(selected, body.improvement, table, book, minimum, demand,
                                               baseline_observations=baseline_observations, derived_claims=claims)
        if claims is not None:
            body = replace(body, improvement=replace(body.improvement, edits=tuple(claims)))
            selected.deliveries = [replace(delivery, quality=claim.quality)
                                   for delivery, claim in zip(selected.deliveries, claims, strict=True)]
        votes = tuple(zip(selected.signals, (f[2] for f in facts), strict=True))
        for i, (fact, pair) in enumerate(zip(facts, pairs, strict=True)):
            key = fact[3]
            if key is not None:
                require(key in book.bounties, "unknown bounty")
                contract = book.bounties[key]
                bounties.check_schedule(book, contract.terms, p.splits)
                contract.tag(book, h, i, fact, pair, rules, score.block)
    if bond:
        if production is None:
            before_backing, after_backing = p.book.mining_backing(account), book.mining_backing(account)
        if header is not None:
            signed_header = grants.ScoreHeader.decode(header.core, policy=int(header._version == V7))
            backing = grants.check_backing(signed_header, header.score_auth, bond,
                                           before_backing, after_backing)
        elif production is None:
            backing = grants.backing_grant(account, grant_id, bond, before_backing, after_backing)
            require(mining_key.public == backing.key, "mining grant backing")
        events = book.mining_events(account)
        reserved, updated_events = grants.reserve_lock(backing, bond, h, events, liability)
        book.reserve_mining_bond(reserved, updated_events[-1])
    book.post(h, model.id, facts)
    mint, payout = book.award_block(h, account, gross, tx["tips"], facts)
    upgrade.finish(book, h, votes, mask)
    upgrades = H("upgrade-state", upgrade.proposal_state(book, rules))
    burned = enrollment.burned + expired + tx["burn"]
    supply = rewards.closing_supply(p.supply, burned, mint)
    require(book.total == supply, "conservation")
    wire = state(None, upgrades, minimum, book, supply, rewards.next_rate(p.base, tx["units"], book.settings), opening, tail)
    base = book.exams.base
    header_type = TestHeader if wide else Header
    if production is not None:
        data = production.encode(body, execution)
        package, part_root = availability(data, body.improvement, payloads, block_cap - production.header_size,
                                         payload_cap, due.admission if due else admission_rules(p.book),
                                         policy=due.policy if due else 0, resources=resources)
    row_count = production.count if production is not None else header.item_count if wide else len(table.items)
    template = header_type(net, p.ids[0], h, p.id, time_ms, difficulty(p.times, p.work[-1], puzzle), account,
                      rules, book.parameters or network.params, base.id, base.suites, model.id, H("state", wire),
                      len(body.transactions), *tx["roots"], row_count, table.root, gain, demand,
                      len(successes)-1, H("block-body", data), bond, package, part_root)
    require(p.chainwork + template.work < 2**128, "chainwork")
    score_header = grants.ScoreHeader.decode(template.core, policy=int(template._version == V7))
    if header is None:
        proof = (grants.MiningProof(grant_id, mining_key.witness(net, "score-attest", template.core + grant_id))
                 if bond else None)
    else:
        proof = header.score_auth
        require(header.core == template.core, "header commitments")
    if production is not None or not wide:
        mode = quoted_mode(score_header, proof)
    if bond and header is None:
        grants.check_backing(score_header, proof, required, before_backing, after_backing)
    mining_seconds = 0.0
    if production is not None:
        header = replace(template, score_auth=proof)
        raw = header.encode()
        selected_header(p, raw, prepared, net=net, network=network)
        check_wire_envelope(header, p, data, prepared)
        ranges = _decode_isolated_body(p, data, header, prepared, resources)
        span = ranges.counted_rows
        scan_items(SpanReader(span, span.length), table.pairs, row_count, table.root)
    elif header is None:
        # A producer reproduces all rows before committing puzzle work.
        require(table.check(bytes(32), bond=0, all_items=True, resources=resources)[1] is None, "producer score")
        mining_start = monotonic()
        header = template.mine(ids=p.ids, proof=proof)
        mining_seconds = monotonic() - mining_start
        header.check_work(p.ids, p.times, p.work[-1], net, puzzle)
    charged = len(header.encode()) + package
    require(charged <= block_cap and len(header.encode()) <= min(book.parameter(6, "HeaderBytes"),
                                                               p.book.parameter(6, "HeaderBytes")), "block bytes")
    if wide:
        table.dispute_budget = score.block
    if production is None:
        checks = check_forward_rows(header, table, tx, settings=book.settings, production_work=panels, jobs=jobs,
                                    resources=resources, **sampling)

    delivery = capacity.Delivery()
    if carrying and any(record.quality > 0 for record in selected.deliveries):
        mapped = p.model if p.model.profile == model.profile else Model(model.profile, _remap(p.model, model.profile))
        deliveries = tuple(capacity.ComparisonDelivery(record.quality, record.commit,
                           tuple(replace(op, dst=locks.bind(op.dst, model.profile)) for op in record.operations))
                           for record, locks in zip(selected.deliveries, applied, strict=True))
        draw_positions = capacity.regular_delivery_positions(pairs[0].draw)
        delivery = capacity.useful_delivery(mapped, [p.model, *(pair.after for pair in pairs)], deliveries,
                                            draw_positions, cache_coefficients=production is None)
    controller = p.controller.advance(parent_delivery, h, delivery)
    if book.settings is not p.book.settings:
        controller = controller.with_rules(capacity_rules(book.settings))
    registrations, _ = admission.finish_registrations(enrollment.state, h, (f[0] for f in facts),
                                                       transition=bool(activation))
    structural = bool(activation or any(lock.changes for lock in applied))
    difficulty_state = (p.outcome_successor(base, h, settings=book.settings) if activation and activation.transition.outcome == 0
                        else p.outcome_difficulty)
    child = Parent(p.ids+(header.id,), p.times+(time_ms,), p.work+(header.work,), model, wire, book, rules,
                   net=net, reset=h if carrying or activation else p.reset, target=demand, successes=successes,
                   registrations=registrations.live, admission=contexts[h].snapshot if trial else None,
                   header=header, previous=p, caps=activation.caps if activation and activation.transition.outcome == 0
                   else p.caps, splits=splits, controller=controller, delivery=delivery, delivery_mode=mode,
                   score_denominator=denominator, recovering=recovering, last_transition=h if activation else p.last_transition,
                   last_structure=h if structural else p.last_structure, edit_locks=applied,
                   service_score_budget=score.block, opened_trial=contexts.get(h), outcome_difficulty=difficulty_state,
                   outcome_baseline=tuple(baseline_observations))
    child = _update_outcome_difficulty(child)
    if production is not None:
        return production.complete(child.header, data, work_total, accounted=charged)
    return Result(child, table, tx, mint, gross, burned, enrollment.burned, payout, len(checks), work_total, charged,
                  mining_seconds, checks if wide else tuple(checks))


@dataclass(frozen=True)
class ArchivedBlock:
    header: bytes | None
    body: bytes | None
    payloads: object = None
    staged: object = None
    siblings: object = None
    supplement: bytes | None = None


def _branch_writer(method):
    @wraps(method)
    def locked(self, *args, **kwargs):
        with self._writer:
            return method(self, *args, **kwargs)
    return locked


class BranchIndex:
    """Reference in-memory equivalent of the node's single branch index."""
    def __init__(self, checkpoint, *, resources=None, sample_store=None):
        from .service import KemDiscovery
        self.tip = checkpoint
        self._writer = RLock()
        self.resources = resources if resources is not None else local_reservations()
        self.kem = KemDiscovery()
        self.pin = checkpoint.height, checkpoint.id
        self.nodes = {checkpoint.id: checkpoint}
        self.tables, self.headers = {}, {}
        self.evidence, self.verdicts, self.excluded = {}, {}, set()
        self.results, self.samples, self.proof_inputs, self.proof_headers = {}, {}, {}, {}
        self.known = set()
        self.sample_store = sample_store
        self.children = {}
        self.ranked = [(-checkpoint.chainwork, checkpoint.id)]
        self.stopped = False
        self.until, self.costs = 0, {}
        self.recheck_unsaved = False

    def selected(self):
        """Capture the pin and its selected history in one read."""
        with self._writer:
            return self.pin, self.tip

    def release(self, wait=2016, *, latest=False, available=None):
        from .history import Unavailable

        with self._writer:
            require(not self.stopped, "finality-conflict")
            index = self.tip.release_index
        if index is None:
            return Unavailable("stable release profile unavailable")
        return index.select(wait, latest=latest, available=available)

    def upgrade_status(self):
        """Report readiness of the currently selected locked proposal."""
        _, tip = self.selected()
        for row in tip.book.proposals.values():
            height = row.activation
            if height is not None:
                checked = tip.book.staged.get(row.id)
                unsupported = checked.unsupported_for_replay if checked is not None else ()
                missing = checked.missing_generators() if checked is not None else ()
                rejecting = any(choice.height == height and choice.proposal == row.id
                                for choice in tip.splits)
                missing_staging = checked is None and not rejecting
                if checked is not None and not rejecting:
                    try:
                        checked.available(row.id, tip.rules, tip.book.exams.base.id)
                    except Pending:
                        missing_staging = True
                return dict(proposal=row.id, activation=height, unsupported_parameters=unsupported,
                            missing_rules=bool(unsupported or missing) and not rejecting,
                            missing_staging=missing_staging, missing_families=missing,
                            pending_settlement=False,
                            rejecting_split=rejecting)
        return None

    def accept_kem_announcement(self, raw):
        self.kem.accept(raw, None if self.stopped else self.tip)

    def discovered_kem_key(self, account):
        return self.kem.key_at(None if self.stopped else self.tip, account)

    @_branch_writer
    def private_state(self):
        """Return local-only restart data. Store it privately with the pinned checkpoint."""
        # A retained scored ancestor remains disputable even below the current window.
        pin = self.nodes[self.pin[1]]
        scored = {bid: (header, self.tables[bid]) for bid, header in self.headers.items()
                  if header.height <= pin.height and pin.ids[header.height] == bid}
        for bid in self.proof_headers:
            if bid in self.tables:
                scored[bid] = self.headers[bid], self.tables[bid]
        return dict(pin=self.pin, sample_version=JOURNAL_VERSION, samples=self.samples.copy(),
                    known=self.known.copy(), scored=scored,
                    recheck_unsaved=self.recheck_unsaved, evidence=self.evidence.copy(),
                    proof_inputs=self.proof_inputs.copy(), proof_headers=self.proof_headers.copy(),
                    verdicts={key: verdict.copy() for key, verdict in self.verdicts.items()},
                    excluded=self.excluded.copy(), stopped=self.stopped)

    @classmethod
    def resume(cls, checkpoint, saved=None, *, resources=None, sample_store=None):
        """Resume trusted local state. Use recover to independently check archive claims."""
        index = cls(checkpoint, resources=resources, sample_store=sample_store)
        # Historical parents from the checkpoint's own chain: late evidence, competing children and superior
        # history below the pin are decided against them instead of an unknown parent.
        node = checkpoint
        for _ in range(checkpoint.retain):
            parent = node.previous
            if parent is None:
                break
            if parent.height + 1 != node.height or checkpoint.ids[parent.height] != parent.id:
                # The supplied checkpoint can explicitly terminate the checked lookback.
                break
            if parent.id in index.nodes:
                break
            index.nodes[parent.id] = parent
            index.children.setdefault(parent.id, []).append(node.id)
            node = parent
        index.recheck_unsaved = saved is None and sample_store is None
        if saved is not None:
            require(saved["pin"] == index.pin, "private state checkpoint")
            known, samples = saved.get("known"), saved.get("samples")
            index.recheck_unsaved = bool(saved.get("recheck_unsaved")) or type(known) is not set
            if type(known) is set:
                index.known.update(known)
            if type(samples) is dict:
                if type(saved.get("sample_version")) is int and saved["sample_version"] == JOURNAL_VERSION:
                    index.samples.update((bid, plan) for bid, plan in samples.items() if bid in index.known)
                index.known.update(samples)
            index.known.update(saved.get("scored", ()))
            index.known.update(saved["proof_headers"])
            verdicts, inputs = saved["verdicts"], saved["proof_inputs"]
            require(inputs.keys() == verdicts.keys() and
                    saved["evidence"] == {key: inputs[key] for key, verdict in verdicts.items()
                                          if verdict["upheld"]}, "private dispute state")
            require(all(H("block-header", raw) == bid for bid, raw in saved["proof_headers"].items()),
                    "private proof header")
            require(type(saved["stopped"]) is bool and
                    (saved["stopped"] or checkpoint.id not in saved["excluded"]), "private finality state")
            index.evidence.update(saved["evidence"])
            index.proof_inputs.update(saved["proof_inputs"])
            index.proof_headers.update(saved["proof_headers"])
            index.verdicts.update((key, verdict.copy()) for key, verdict in verdicts.items())
            scored = saved.get("scored", {})
            try:
                for bid, (header, table) in scored.items():
                    require(header.id == bid, "private proof table")
                    index.tables[bid] = _restore_proof_table(header, table, index.resources)
                    index.headers[bid] = header
            except Exception:
                index.tables.clear()
                raise
            index.excluded.update(saved["excluded"])
            index.stopped = saved["stopped"]
        return index

    @classmethod
    def recover(cls, network, checkpoint, records, load, *, proofs=(), resources=None):
        """Audit a parent-first sequence of block IDs after an authenticated boundary.

        ``load(id)`` supplies an ArchivedBlock or None. Include every known
        candidate, including side branches. Proof entries are (bytes, verdict)
        pairs. Results, exclusions and verdicts are derived from replay before
        selecting a head. The caller supplies and authenticates the boundary.
        """
        index = cls.resume(checkpoint, resources=resources)
        try:
            for bid in records:
                entry = load(bid)
                if entry is None or entry.header is None:
                    raise Pending("missing archive header")
                with index.resources.hold(memory=STREAM_MEMORY + getsizeof(entry.header)):
                    if H("block-header", entry.header) != bid:
                        raise Pending("missing archive header")
                    # The common header prefix is used only to locate the checked parent.
                    reader = Reader(entry.header)
                    require(reader.take(2) in (V6, V7, V8), "version")
                    reader.skip(8 + 32)
                    height, parent_id = reader.uint(8), reader.take(32)
                require(bid not in index.results, "duplicate archive block")
                if bid in index.excluded or parent_id in index.excluded:
                    index.excluded.add(bid)
                else:
                    parent = index.nodes.get(parent_id)
                    if parent is None:
                        raise Pending("missing archive parent")
                    require(height == parent.height + 1, "wrong-branch")
                    try:
                        index.stage(network, parent, entry.body, entry.payloads, header=entry.header,
                                    all_items=True, staged=entry.staged, siblings=entry.siblings,
                                    supplement=entry.supplement)
                    except Mismatch:
                        pass  # The full check derived and recorded a public fault.
                del entry
            for proof, expected in proofs:
                # Replay of a completed filing may already have decided this
                # exact proof without retaining a full forward table for its sibling.
                if proof[:2] == WIDE_DISPUTE_VERSION:
                    bid = policy1_dispute_target(proof)
                elif proof[:2] == u16(4):
                    from .proofs import safety_item_location

                    bid = safety_item_location(proof)[0]
                else:
                    check_dispute_bounds(proof)
                    bid = decode_dispute(proof)[0]
                key = bid, expected["index"]
                verdict = index.verdicts[key] if index.proof_inputs.get(key) == proof else index.dispute(proof)
                require(verdict == expected, "archive dispute verdict")
            index.select()
        except Exception:
            index.results.clear()
            index.tables.clear()
            raise
        return index

    @_branch_writer
    def stage(self, network, p, data, payloads=None, *, header, all_items=False, staged=None, siblings=None,
              supplement=None):
        require(not self.stopped, "finality-conflict")
        require(self.nodes.get(p.id) is p and p.id not in self.excluded, "unknown or excluded parent")
        if header is None:
            raise Pending("missing-data")
        with self.resources.hold(memory=STREAM_MEMORY + getsizeof(header)):
            header_envelope(p, header)
            bid = H("block-header", header)
        require(bid not in self.excluded, "excluded target")
        previous = self.results.get(bid)
        parsed = previous.child.header if previous is not None else None
        if parsed is not None:
            require(parsed.net == p.net_at(p.height+1), "wrong-branch")
            require(parsed.parent == p.id and parsed.height == p.height+1, "wrong-branch")
        if previous is not None and (not all_items or previous.checked == parsed.item_count):
            if data is None:
                raise Pending("missing-data")
            with self.resources.hold(memory=STREAM_MEMORY + getsizeof(data)):
                if len(data) > parsed.package_bytes or parsed.body_id != H("block-body", data):
                    raise Pending("missing-data")
            return previous
        def begin():
            self.known.add(bid)

        def remember(plan):
            begin()
            self.samples[bid] = plan

        try:
            result = _replay(network, p, data, payloads, header=header, staged=staged, siblings=siblings,
                             all_items=all_items, saved_plan=self.samples.get(bid),
                             known_plan=self.recheck_unsaved or bid in self.known,
                             remember_plan=remember, begin_plan=begin, resources=self.resources,
                             sample_store=self.sample_store, observe_filing=self._record_filing, supplement=supplement)
        except Mismatch as failure:
            # The target has passed all checks up to local reproduction.
            parsed = failure.header
            table = failure.table
            if parsed._version == V7:
                index, pair, item = self._bind_wide(failure.evidence, parsed, table)
                cost = pair.dispute_work(item.position, table.proof_context[0])
            elif parsed._version == V8:
                from .proofs import bind_safety_item

                index, pair, item = bind_safety_item(failure.evidence, parsed, table)
                cost, _ = _safety_item_prices(pair, item.position, p.book.settings)
            else:
                index, _, _, cost = preflight_dispute(failure.evidence, bid, table.pairs,
                                                      parsed.item_count, parsed.item_root)
            self.headers[bid], self.tables[bid] = parsed, failure.table
            self._record(parsed, failure.evidence, dict(index=index, work=cost, upheld=True,
                                                       reason="item-mismatch"))
            raise
        self.add(result)
        return self.results[result.child.id]

    @_branch_writer
    def add(self, result):
        p = result.child
        require(not self.stopped, "finality-conflict")
        require(p.previous is self.nodes.get(p.header.parent), "unknown parent")
        require(p.splits == self.tip.splits and p.ids[0] == self.tip.ids[0], "wrong-branch")
        require(p.id not in self.excluded and p.header.parent not in self.excluded, "excluded target")
        if p.id in self.nodes:
            previous = self.results.get(p.id)
            if previous is not None:
                if result.checked > previous.checked:
                    self.results[p.id] = replace(result, child=previous.child)
                return
            result = replace(result, child=self.nodes[p.id])
        else:
            self.nodes[p.id] = p
            self.children.setdefault(p.header.parent, []).append(p.id)
            heappush(self.ranked, (-p.chainwork, p.id))
        self.results[p.id] = result
        self.known.add(p.id)
        if result.checked_positions:
            plan = FULL_CHECK if result.checked == p.header.item_count else result.checked_positions
            self.samples.setdefault(p.id, plan)
        if p.header.item_count:
            self.headers[p.id], self.tables[p.id] = p.header, result.table
        self._record_filing(result.transactions["filing"])

    def _record_filing(self, filing):
        if filing is not None:
            key = filing.target.id, filing.verdict["index"]
            if self.proof_inputs.get(key) != filing.proof:
                self._record(filing.target, filing.proof, filing.verdict)

    def _record(self, header, proof, verdict):
        bid = header.id
        key = bid, verdict["index"]
        self.verdicts[key] = verdict.copy()
        self.proof_inputs[key] = proof
        self.proof_headers[bid] = header.encode()
        if verdict["upheld"]:
            self.evidence[key] = proof
            pending = [bid]
            while pending:
                target = pending.pop()
                if target not in self.excluded:
                    self.excluded.add(target)
                    pending.extend(self.children.get(target, ()))
            if header.height <= self.pin[0] and self.tip.ids[header.height] == bid:
                self.stopped = True
                raise ValueError("finality-conflict")
            if header._version in (V7, V8) and self.tip.id in self.excluded:
                self.tip = self._best_tip(keep_checkpoint=True)
        return verdict

    def _proof_table(self, bid):
        node = self.nodes.get(bid)
        if bid not in self.headers and (node is None or (node.header is not None and node.header.item_count)):
            raise Pending("missing-data")
        require(bid in self.tables, "unscored")
        header, table = self.headers[bid], self.tables[bid]
        require(header.id == bid, "wrong-branch")
        require(header.item_root == table.root, "item root")
        return header, table

    def _bind_wide(self, proof, header, table):
        if table.resources is not self.resources:
            raise Pending("comparison input uses a different capacity pool")
        settings, _, _ = table.proof_context
        with JobExecution.for_test(settings, resources=self.resources) as jobs:
            return bind_policy1_dispute(proof, header.id, table.pairs, header.item_count, header.item_root,
                                        jobs=jobs, table=table)

    def item_proof(self, block, comparison, position):
        """Produce evidence at a location in the target's checked historical table."""
        with self._writer:
            header, table = self._proof_table(block)
        rows = SAFETY_ROWS if header._version == V8 else RowLayout(table.pairs[0].draw).rows
        require(type(comparison) is int, "comparison index")
        pair = comparison - table.pairs[0].number
        require(0 <= pair < len(table.pairs), "comparison index")
        require(type(position) is int and 0 <= position < rows, "item position")
        index = pair * rows + position
        if header._version == V7:
            if table.resources is not self.resources:
                raise Pending("comparison input uses a different capacity pool")
            settings, _, _ = table.proof_context
            with JobExecution.for_test(settings, resources=self.resources) as jobs:
                return table.dispute(block, index, jobs=jobs)
        return table.dispute(block, index)

    @_branch_writer
    def dispute(self, proof, peer=None):
        """Check public evidence. peer=None is a locally admitted check, independent of unsolicited limits."""
        wide = proof[:2] == WIDE_DISPUTE_VERSION
        founding = proof[:2] == u16(4)
        if founding:
            from .proofs import SAFETY_ITEM_DISPUTE_BYTES, bind_safety_item

            require(34 <= len(proof) <= SAFETY_ITEM_DISPUTE_BYTES, "safety proof size")
            bid = proof[2:34]
        elif wide:
            bid = policy1_dispute_target(proof)
            item = None
        else:
            check_dispute_bounds(proof)
            bid, item, _ = decode_dispute(proof)
        header, table = self._proof_table(bid)
        require(wide == (header._version == V7) and founding == (header._version == V8), "version")
        parent = self.nodes.get(header.parent)
        if parent is None and header.height <= self.tip.height and self.tip.ids[header.height - 1] == header.parent:
            parent = self.tip.ancestor(header.height - 1)
        if parent is None:
            raise Pending("missing work ancestry")
        if founding:
            index, pair, item = bind_safety_item(proof, header, table)
            cost, _ = _safety_item_prices(pair, item.position, parent.book.settings)
            budget = prices(parent).block
        elif wide:
            index, pair, item = self._bind_wide(proof, header, table)
            settings, tokenizer, _ = table.proof_context
            cost, budget = pair.dispute_work(item.position, settings), table.dispute_budget
        else:
            position = max(item.comparison - 1, 0) * ROWS + item.position
            require(item.position < ROWS and position < len(table.items) and table.items[position] == item,
                    "disputed item")
            args = proof, bid, table.pairs, header.item_count, header.item_root
            index, _, _, cost = preflight_dispute(*args)
            budget = prices(parent).block
        if (bid, index) in self.verdicts:
            return self.verdicts[bid, index].copy()
        require(cost <= budget, "dispute work")
        charged = ()
        if peer is not None:
            # 08 §6.5 unsolicited limit by peer and target. Each window admits at least one proof
            # that fits the target's frozen ScoreBudget.
            if monotonic() >= self.until:
                self.until, self.costs = monotonic()+60, {}
            allowance = max(BUDGET, budget)
            charged = (0, peer), (1, bid)
            for key in charged:
                require(self.costs.get(key, 0) + cost <= allowance, "rate-limited")
            for key in charged:
                self.costs[key] = self.costs.get(key, 0) + cost
        try:
            if founding:
                verdict = _safety_verdict(pair, item, index, cost, self.resources)
            elif wide:
                if item.kind == 25 and tokenizer is None:
                    raise Pending("missing pinned generated tokenizer")
                verdict = _wide_dispute_verdict(pair, item, index, cost, settings,
                                                tokenizer if item.kind == 25 else None, self.resources)
            else:
                verdict = verify_dispute(*args, budget, resources=self.resources)
        except Exception:
            for key in charged:
                if self.costs[key] == cost:
                    del self.costs[key]
                else:
                    self.costs[key] -= cost
            raise
        return self._record(header, proof, verdict)

    def _best_tip(self, *, keep_checkpoint=False):
        while self.ranked[0][1] in self.excluded:
            heappop(self.ranked)
        best = self.nodes[self.ranked[0][1]]
        height, pinned = self.pin
        if keep_checkpoint and (height > best.height or best.ids[height] != pinned):
            # A competing history might itself be excluded by an admitted
            # proof. Publish a survivor of the current checkpoint until select.
            eligible = (rank for rank in self.ranked if rank[1] not in self.excluded
                        and self.nodes[rank[1]].height >= height and self.nodes[rank[1]].ids[height] == pinned)
            best = self.nodes[min(eligible)[1]]
        return best

    @_branch_writer
    def select(self, *, proofs=()):
        """Publish the best tip and advance the checkpoint after processing admitted proofs."""
        require(not self.stopped, "finality-conflict")
        for proof in proofs:
            self.dispute(proof)
        best = self._best_tip()
        height, pinned = self.pin
        if height > best.height or best.ids[height] != pinned:
            self.stopped = True
            raise ValueError("finality-conflict")
        origins = []
        origin = best
        while origin.height > height:
            origins.append(origin)
            origin = origin.previous
        finalized = height
        for origin in reversed(origins):
            if best.height - origin.height < origin.book.parameter(6, "Finality"):
                break
            finalized = origin.height
        self.tip, self.pin = best, (finalized, best.ids[finalized])
        return best
