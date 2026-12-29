"""Job execution for isolated policy-1 histories with authenticated inputs."""
from contextlib import contextmanager
from dataclasses import dataclass
from math import prod
from sys import getsizeof
from types import MappingProxyType

from .consensus import Pending
from .families import history
from .families.api import InvalidCommitment, InvalidRules, Job, StageCounters
from .families.notation import check_tokenizer_mapping
from .exam import Policy1Draw, check_history, check_row, exam_scorer, generated_ids, score_item
from .guards import pinned_decoder
from .model import EMBED, HEAD, Model, V
from .nbe import require
from .node_stream import STREAM_MEMORY
from .outcome import BASE_ROWS, FamilyNotImplemented

PANEL_RESERVATION_MEMORY = 4096


@dataclass(frozen=True)
class JobReservation:
    """Inputs to the caller's local capacity planner.

    A panel request lives as long as its returned table. Reader and row
    scratch, scorers and endpoint execution use separate nested requests.
    """

    operation: str
    draw: Policy1Draw | None = None
    position: int | None = None
    model: Model | None = None
    job: Job | None = None
    raw_bytes: int = 0
    rows: int = 0
    pairs: int = 0
    backing_bytes: int = 0


def scorer_memory(model):
    """Price the Python scorer's sparse weights and persistent caches."""
    profile = model.profile
    layout = profile.layout
    raw_bytes = sum(map(len, model.fields.values()))
    memory = STREAM_MEMORY + 512 * (len(layout) + len(model.fields))
    if profile.tag != 1:
        # Packed groups fill in missing values, so price each touched field's
        # complete logical groups, even if few of its coefficients are nonzero.
        return memory + 12 * raw_bytes
    dense = set()
    head = embed = 0
    for (i, _), raw in model.fields.items():
        tensor = layout[i]
        if tensor.name == HEAD:
            head += min(len(raw) // (4 * profile.h), len(raw) - raw.count(b"\x00"))
        elif tensor.name == EMBED:
            embed += min(len(raw) // (4 * profile.h), len(raw) - raw.count(b"\x00"))
        elif tensor.name.startswith("layers."):
            dense.add(i)
    # Tiny may cache one distribution per embedded token. Its cache clears at
    # the scorer's existing entry threshold and may overshoot by one row.
    cached = min(embed * head, (1 << 20) + head)
    return memory + 12 * raw_bytes + 48 * sum(prod(layout[i].shape) for i in dense) + 384 * cached


def endpoint_memory(model, tokens):
    """Admit one live causal session, including its recurrent and attention state."""
    p = model.profile
    cache = 0
    configs = p.configs[:-1]
    if p.tag == 1 and not any(p.layout[i].name.startswith("layers.") for i, _ in model.fields):
        configs = ()
    for layer, cfg in enumerate(configs):
        if cfg.bypass:
            continue
        local = p.local(layer)
        if layer % 4 == 3:
            cache += tokens * (local.a * (local.u + local.w + 4) + local.i + 16)
        else:
            cache += local.b * local.c * (4 * local.c + 32)
    width = max(p.h, *(cfg.width for cfg in p.configs))
    return STREAM_MEMORY + 64 * (cache + 64 * width + 4 * tokens) + 512 * min(V, sum(
        len(raw) // 4 for (i, _), raw in model.fields.items() if p.layout[i].name == HEAD))


def job_memory(request):
    """Convert authenticated shape and model layout to a local heap request."""
    op = request.operation
    if op == "tokenizer":
        return STREAM_MEMORY + 32 * request.raw_bytes
    if op in ("panel", "draw"):
        draw = request.draw
        draw_bytes = 0 if draw is None else (
            getsizeof(draw.wire) + getsizeof(draw.jobs) + getsizeof(draw.ordinals)
            + sum(getsizeof(job) + getsizeof(job[2]) for job in draw.jobs)
            + 256 * len(draw.schedule.bands))
        overhead = (4096 + PANEL_RESERVATION_MEMORY + 1024 * request.pairs if op == "panel" else 2048)
        return overhead + request.backing_bytes + draw_bytes
    if op == "scorer":
        return scorer_memory(request.model)
    if op == "row":
        return 2048 + 96 * request.rows
    if op == "selection":
        return STREAM_MEMORY + 96 * request.rows
    if op == "item path":
        # One selected encoded row and a logarithmic frontier.
        from .verification import WIDE_DISPUTE_BYTES

        return STREAM_MEMORY + 112 * min(request.raw_bytes, WIDE_DISPUTE_BYTES)
    if request.job is not None:
        limits = request.job.reservations
        tokens = limits.input_ids + limits.output_ids
        memory = (STREAM_MEMORY + 192 * tokens + 4 * limits.decoded_bytes
                  + 192 * ((limits.swap_entries or 0) + (limits.arithmetic_cells or 0)))
    else:
        kind, _, data = request.draw.jobs[request.position]
        tokens = len(data) if kind < 7 else 256 if kind < 17 else len(data) + 64
        memory = STREAM_MEMORY + 192 * tokens
    if request.model is not None:
        memory += endpoint_memory(request.model, tokens)
    return memory


class JobExecution:
    @classmethod
    @contextmanager
    def for_test(cls, settings, *, resources=None, reserve=None, tokenizer=None):
        """Bind the settings and 01 decoder for one isolated history.

        A reservation callback returns a context manager or None when local
        capacity is unavailable. It may raise Pending to report a nested wait.
        """
        if settings is None:
            raise Pending("missing generated exam settings")
        try:
            enabled = settings[5, "OutcomeEnabled"][0]
            version = settings[6, "Version"][0]
            for name in ("OutcomeBuild", "OutcomeCheck"):
                settings[5, name][0]
        except KeyError as error:
            raise Pending("missing generated exam settings") from error
        if (enabled, version) != (1, 7):
            raise InvalidRules("job execution requires policy 1 settings")
        require(resources is None or reserve is None, "one job capacity planner")
        jobs = cls(MappingProxyType(dict(settings)), reserve, resources)
        if tokenizer is None:
            yield jobs
            return
        with jobs.reservation("tokenizer", raw_bytes=len(tokenizer)):
            try:
                jobs.decode = pinned_decoder(tokenizer)
            except ValueError as error:
                raise Pending("missing pinned generated tokenizer") from error
            check_tokenizer_mapping(jobs.decode)
            try:
                yield jobs
            finally:
                jobs.decode = None

    def __init__(self, settings, reserve, resources=None):
        self.settings = settings
        self.reserve = reserve
        self.resources = resources
        self.decode = None

    @contextmanager
    def reservation(self, operation, **inputs):
        if self.reserve is None and self.resources is None:
            raise Pending(f"unknown local capacity for {operation}")
        try:
            request = JobReservation(operation, **inputs)
            reservation = (self.resources.hold(memory=job_memory(request)) if self.resources is not None
                           else self.reserve(request))
            if reservation is None:
                raise Pending(f"insufficient local capacity for {operation}")
            with reservation:
                yield
        except FamilyNotImplemented as error:
            raise Pending(str(error)) from error
        except (MemoryError, OSError) as error:
            raise Pending(f"local {operation} unavailable") from error

    def require_tokenizer(self):
        if self.decode is None:
            raise Pending("missing pinned generated tokenizer")

    def generated_job(self, draw, position):
        if draw is None:
            raise Pending("missing generated draw")
        require(isinstance(draw, Policy1Draw), "generated draw")
        if draw.schedule is None:
            raise Pending("missing policy 1 schedule")
        self.require_tokenizer()
        return Job(draw.schedule, draw.seed, position, settings=self.settings)

    def _resolve(self, draw, position):
        if draw is None:
            raise Pending("missing policy 1 draw")
        require(isinstance(draw, Policy1Draw), "policy 1 draw")
        if draw.schedule is None:
            raise Pending("missing policy 1 schedule")
        require(type(position) is int and 0 <= position < draw.schedule.rows, "policy 1 position")
        return self.generated_job(draw, position) if position >= BASE_ROWS else None

    @contextmanager
    def scorer(self, model, definition):
        if model is None or definition is None:
            raise Pending("missing policy 1 scorer inputs")
        with self.reservation("scorer", model=model):
            yield exam_scorer(model, definition, cache_packed=self.resources is None)

    def check_endpoint(self, draw, position, row, ids):
        job = self._resolve(draw, position)
        if job is None:
            require(draw.jobs[position][0] >= 17, "stored guard position")
            if draw.decode is None:
                raise Pending("missing stored guard tokenizer")
        else:
            check_row(25, row)
        with self.reservation("history", draw=draw, position=position, job=job):
            if job is None:
                check_history(draw, position, ids, row)
            else:
                history.replay(job, ids, decode=self.decode, claimed_value=row[0],
                               check_counters=StageCounters(job))

    def score_endpoint(self, draw, position, scorer):
        job = self._resolve(draw, position)
        with self.reservation("production", draw=draw, position=position, model=scorer.model, job=job):
            if job is None:
                return self._score_stored(draw, position, scorer)
            result = history.run(job, greedy=scorer.greedy_prefix_session(),
                                 decode=self.decode, check_counters=StageCounters(job))
            return (result.value, []), result.ids

    def _score_stored(self, draw, position, scorer):
        guard = draw.jobs[position][0] >= 17
        if guard and draw.decode is None:
            raise Pending("missing stored guard tokenizer")
        row, _, trace = score_item(draw, position, scorer)
        return row, generated_ids(trace) if guard else ()

    def matches_endpoint(self, draw, position, scorer, row, ids):
        job = self._resolve(draw, position)
        with self.reservation("causal", draw=draw, position=position, model=scorer.model, job=job):
            if job is None:
                return self._score_stored(draw, position, scorer) == (row, ids)
            predict = scorer.greedy_prefix_session()
            index = 0
            matches = True

            def compare(prefix):
                nonlocal index, matches
                chosen = predict(prefix)
                if type(chosen) is not int or not 0 <= chosen < V:
                    raise InvalidRules("Greedy callback ID range")
                token = ids[index]
                matches &= chosen == token
                index += 1
                # Continue on the committed causal prefix, even after a mismatch.
                return token

            try:
                replayed = history.replay(job, ids, decode=self.decode, greedy=compare,
                                          check_counters=StageCounters(job))
            except InvalidCommitment:
                return False
            return matches and (replayed.value, []) == row
