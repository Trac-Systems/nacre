"""Digital logic and discrete convolution for generator 1."""

from dataclasses import dataclass
from itertools import chain

from ..outcome import FamilyNotImplemented
from .api import (Answer, BoundedStreams, BuildCounters, CheckContext, Counter, Fail, FamilyState,
                  InputSink, InvalidRules, InvalidTurn, Job, Pass, StageCounters, Turn, TurnResult)
from .math import I64_MAX, I64_MIN, checked_i64, checked_integer
from .notation import integer_list, write_prompt
from .stream import S, U


_MAX_ORDER = 10
_MAX_WIRES = 4 * _MAX_ORDER
_MAX_ANSWERS = _MAX_ORDER**2
_KERNEL_CELLS = 9


@dataclass(frozen=True, slots=True)
class _Logic(FamilyState):
    context: CheckContext
    bits: tuple[int, ...]
    gates: tuple[tuple[int, int], ...]


@dataclass(frozen=True, slots=True)
class _Convolution(FamilyState):
    context: CheckContext
    image: tuple[int, ...]
    kernel: tuple[int, ...]


def generate(job: Job, streams: BoundedStreams, sink: InputSink, counters: BuildCounters) -> FamilyState:
    family = job.key.family
    if job.key.generator != 1 or family not in (26, 27):
        raise FamilyNotImplemented(job.key)
    if counters is not streams.counters or counters.job is not job or sink.job is not job:
        raise InvalidRules("generated array build resources belong to a different job")
    if sink.written:
        raise InvalidRules("generated initial prompt requires an empty sink")

    p = 3 + job.key.level
    fields = 7 * p if family == 26 else p * p + _KERNEL_CELLS
    if 8 + 2 * fields > job.reservations.input_ids:
        raise InvalidRules("generated input ID bound")
    if fields > job.reservations.words - counters.snapshot()[Counter.WORDS]:
        raise InvalidRules("generated job words bound")
    counters.record_work(fields + 20, fields)

    if family == 26:
        bits = tuple(U(streams, 2) for _ in range(p))
        gates = tuple((U(streams, j), U(streams, j)) for j in range(p, 4 * p))
        write_prompt(job, chain(bits, chain.from_iterable(gates)), sink)
        return _Logic(job.check_context, bits, gates)

    image = tuple(S(streams, 9) for _ in range(p * p))
    kernel = tuple(S(streams, 3) for _ in range(9))
    write_prompt(job, chain(image, kernel), sink)
    return _Convolution(job.check_context, image, kernel)


def _logic_matches(state: _Logic, submitted: tuple[int, ...], p: int) -> bool:
    if any(type(bit) is not int or bit not in (0, 1) for bit in state.bits):
        raise InvalidRules("generated input bit range")

    wires = list(state.bits)
    matches = True
    for j, sources in enumerate(state.gates, p):
        if type(sources) is not tuple or len(sources) != 2:
            raise InvalidRules("generated gate arity")
        left, right = sources
        if (type(left) is not int or type(right) is not int
                or not (0 <= left < j and 0 <= right < j)):
            raise InvalidRules("generated gate wire range")
        product = checked_integer(state.context, wires[left] * wires[right])
        bit = checked_integer(state.context, 1 - product)
        wires.append(bit)
        matches &= submitted[j - p] == checked_i64(bit)
    return matches


def _convolution_matches(state: _Convolution, submitted: tuple[int, ...], p: int) -> bool:
    if any(type(pixel) is not int or not -9 <= pixel <= 9 or pixel == 0 for pixel in state.image):
        raise InvalidRules("generated image value range")
    if any(type(tap) is not int or not -3 <= tap <= 3 or tap == 0 for tap in state.kernel):
        raise InvalidRules("generated kernel value range")

    matches = True
    for i in range(p):
        for j in range(p):
            total = 0
            for u in range(3):
                row = i + 1 - u
                for v in range(3):
                    column = j + 1 - v
                    if 0 <= row < p and 0 <= column < p:
                        pixel = state.image[p * row + column]
                        tap = state.kernel[3 * u + v]
                        product = checked_integer(state.context, tap * pixel)
                        total = checked_integer(state.context, total + product)
            matches &= submitted[p * i + j] == checked_i64(total)
    return matches


def check(context: CheckContext, turn: Turn, state: FamilyState, counters: StageCounters) -> TurnResult:
    family = context.key.family
    if context.key.generator != 1 or family not in (26, 27):
        raise FamilyNotImplemented(context.key)
    if (not isinstance(state, _Logic if family == 26 else _Convolution) or state.context is not context
            or counters.job is not context or isinstance(counters, BuildCounters)):
        raise InvalidRules("generated array check requires this job's state and counters")
    if not isinstance(turn, Answer):
        return Fail()

    p = 3 + context.key.level
    if isinstance(state, _Logic):
        if len(state.bits) != p or len(state.gates) != 3 * p:
            raise InvalidRules("generated logic dimensions")
        arity, retained = 3 * p, 7 * p
        scratch, visits = _MAX_WIRES, 4 * p
    else:
        if len(state.image) != p * p or len(state.kernel) != 9:
            raise InvalidRules("generated convolution dimensions")
        arity, retained = p * p, p * p + _KERNEL_CELLS
        scratch, visits = 0, retained + (1 + _KERNEL_CELLS) * arity

    # Reserve the fixed answer buffer and one visit per field before scanning.
    counters.record_work(retained + _MAX_ANSWERS + 8, arity)
    try:
        submitted = integer_list(context, turn.text, arity, I64_MIN, I64_MAX)
    except InvalidTurn:
        return Fail()

    counters.record_work(retained + 2 * _MAX_ANSWERS + 16 + scratch, visits + arity)
    matches = (_logic_matches(state, submitted, p) if isinstance(state, _Logic)
               else _convolution_matches(state, submitted, p))
    return Pass() if matches else Fail()
