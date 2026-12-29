"""Trial timing and checked-parent conditions (spec 06, Trials)."""
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .catalog import Policy1Catalog
from .consensus import Pending
from .crypto import V6
from .exam import Draw, Policy1Draw
from .model import MAX_U64
from .nbe import H, Reader, V1, checked_net, require, root, seq, u64
from .rewards import VESTING_END

if TYPE_CHECKING:
    from .admission import TrialContext
    from .outcome import FrozenPlan


class MissingTrialData(Pending, LookupError):
    """Checked ancestry or draw data that has yet to be provided."""


@dataclass(frozen=True)
class TrialRules:
    length: int = 18
    register: int = 2
    exam_delay: int = 2
    burial: int = 2

    def __post_init__(self):
        require(self.register >= 1 and self.exam_delay >= 0 and self.burial >= 0
                and self.register + self.exam_delay + self.burial + 2 <= self.length, "trial rules")


@dataclass(frozen=True)
class Trial:
    a: int
    j: int
    c: int
    s: int
    f: int
    b: int

    @property
    def anchor_height(self):
        return self.a - 1


def check_trial_headroom(landing, maturity, *, safety=False):
    horizon = max(maturity, VESTING_END) if safety else maturity
    require(0 < landing <= MAX_U64 - horizon, "trial deadline")


def open_trial(start, last_reset, rules=TrialRules(), *, maturity=100, safety=False):
    """Call on an ordinary height with the reset height from its checked parent."""
    require(0 <= last_reset < start and maturity >= 0, "trial start")
    c = start + rules.register - 1
    s = c + 1 + rules.exam_delay
    b = start + rules.length - 1
    check_trial_headroom(b, maturity, safety=safety)
    return Trial(start, (start - 1 - last_reset) // rules.length, c, s, s + rules.burial + 1, b)


def landing_start(height, last_transition, rules=TrialRules(), *, transition=False):
    """The unique candidate start, before checking its own frozen terms."""
    start = height - rules.length + 1
    return start if not transition and start > last_transition else None


def registering_starts(height, last_transition, rules=TrialRules(), *, transition=False):
    return range(0) if transition else range(max(last_transition + 1, height - rules.register + 1), height + 1)


def check_layout_age(trial, last_structural):
    require(trial.anchor_height >= last_structural, "stale structural anchor")


def check_delay(net, draw_height, draw_block, ends, *, segments=1024, steps=16777216):
    """Check all supplied delay segments under the original trial rules."""
    require(len(draw_block) == 32 and 1 <= segments <= 1024 and 1 <= steps <= 16777216
            and len(ends) == segments, "delay proof")
    domain = V1 + checked_net(net) + u64(draw_height)
    point = H("draw-input", domain + draw_block)
    for end in ends:
        require(len(end) == 32, "delay end")
        for _ in range(steps):
            point = H("draw-step", V1 + point)
        require(point == end, "delay end")
    return H("seed", domain + point)


def decode_delay(data, *, segments=1024):
    reader = Reader(data)
    reader.version(V1)
    ends = tuple(reader.items(lambda: reader.take(32), segments, 32))
    reader.finish()
    require(len(ends) == segments, "delay segments")
    return ends


@dataclass(frozen=True)
class DrawTerms:
    anchor: bytes
    start: int
    trial: int
    draw_height: int
    draw_block: bytes
    seed: bytes
    view: bytes
    draw: bytes


def check_draw(trial, anchor, net, checked_height, checked_draw_block, view, ends, claimed,
               *, segments=1024, steps=16777216):
    """Bind the proof and 05 draw to checked ancestry and an independently derived View."""
    require(checked_height >= trial.f - 1, "draw burial")
    if checked_draw_block is None or view is None:
        raise MissingTrialData("missing draw history")
    _check_draw_ancestry(trial, anchor, checked_draw_block, claimed)
    seed = check_delay(net, trial.s, checked_draw_block, ends, segments=segments, steps=steps)
    require((claimed.seed, claimed.view) == (seed, view.id), "seed or view")
    draw = Draw(seed, view)
    require(claimed.draw == draw.id and claimed.view == draw.pool, "changed draw")
    return draw


def _check_draw_ancestry(trial, anchor, checked_draw_block, claimed):
    require((claimed.anchor, claimed.start, claimed.trial, claimed.draw_height, claimed.draw_block)
            == (anchor, trial.a, trial.j, trial.s, checked_draw_block), "trial draw ancestry")


@dataclass(frozen=True)
class FrozenOutcomeTrial:
    """Draw terms from a checked test anchor, shared for the lifetime of a start."""
    context: "TrialContext"
    catalog: Policy1Catalog
    frozen: "FrozenPlan"
    segments: int = 1024
    steps: int = 16777216

    def __post_init__(self):
        require(isinstance(self.catalog, Policy1Catalog) and self.context.pool == self.catalog.id
                and self.frozen.registry == self.catalog.registry, "frozen Pool or registry")
        require(len(self.context.anchor) == len(self.context.rules) == 32, "frozen trial hashes")
        checked_net(self.context.net)
        require(1 <= self.segments <= 1024 and 1 <= self.steps <= 16777216, "delay proof")

    def release(self, checked_height, checked_draw_block, exams, ends, claimed):
        terms = self.context
        require(checked_height >= terms.trial.f - 1, "draw burial")
        if checked_draw_block is None or exams is None:
            raise MissingTrialData("missing draw history")
        _check_draw_ancestry(terms.trial, terms.anchor, checked_draw_block, claimed)
        require(len(ends) == self.segments, "delay proof")
        require(all(len(end) == 32 for end in ends), "delay end")
        view = exams.view(terms.trial)
        require(view.base == self.catalog.id, "frozen View base")
        require(claimed.view == view.id, "seed or view")
        seed = check_delay(terms.net, terms.trial.s, checked_draw_block, ends, segments=self.segments,
                           steps=self.steps)
        require(claimed.seed == seed, "seed or view")
        draw = Policy1Draw.from_view(seed, view, self.frozen)
        require(claimed.draw == draw.id, "changed draw")
        return draw

    def landing(self, height, checked_draw_block, exams, ends, claimed, reveals, registration_root, *, slots):
        """Bind the selected Reveal projections after their historical grammar was checked."""
        terms = self.context
        require(height == terms.trial.b, "improvement height")
        if claimed is None:
            require(not (ends or reveals) and registration_root is None, "absent improvement")
            return None
        require(terms.policy == self.catalog.policy, "opening policy")
        require(0 < len(reveals) <= slots, "slot count")
        ids = tuple(reveal.commit for reveal in reveals)
        require(len(set(ids)) == len(ids) and registration_root == root(ids), "registration root")
        for reveal in reveals:
            require(reveal.policy == terms.policy, "opening policy")
            require((reveal.net, reveal.anchor, reveal.start, reveal.trial)
                    == (terms.net, terms.anchor, terms.trial.a, terms.trial.j), "opening commitment")
            require(reveal.draw == claimed.draw, "changed draw")
        return self.release(height - 1, checked_draw_block, exams, ends, claimed)


def check_expected_landing(expected, position, parent_model):
    """Check a listed edit before any application or score work."""
    if expected is not None:
        require(len(expected) == 32, "expected parent hash")
        require(position == 0, "parent position")
        if parent_model is None:
            raise MissingTrialData("missing parent model")
        require(expected == parent_model, "parent-result")


@dataclass(frozen=True)
class ExamAttempts:
    seals: int = 0
    opens: int = 0
    opening_bytes: int = 0

    def include(self, tag, tagged_bytes, *, maximum=4, action_bytes=32768, all_opening_bytes=131072):
        """Count included actions before dispatch, regardless of receipt or trial."""
        require(tag in (56, 57) and 0 < tagged_bytes <= action_bytes, "exam action")
        seals = self.seals + (tag == 56)
        opens = self.opens + (tag == 57)
        opening_bytes = self.opening_bytes + (tagged_bytes if tag == 57 else 0)
        require(seals <= maximum and opens <= maximum and opening_bytes <= all_opening_bytes,
                "exam attempt limit")
        return ExamAttempts(seals, opens, opening_bytes)


def encode_delay(ends):
    require(all(len(end) == 32 for end in ends), "delay end")
    return V1 + seq(ends, 1024)
