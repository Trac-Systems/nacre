"""Greedy generation and replay of complete generated histories."""

from collections.abc import Sequence

from ..model import V
from ..scorer import F, STOPS
from . import check, generate
from .api import (Answer, BuildCounters, Call, Counter, Fail, Greedy, HistoryResult, InputSink,
                  InvalidCommitment, InvalidRules, InvalidTurn, Job, Pass, Reply, SpanDecoder,
                  StageCounters, Turn)
from .notation import ORDINARY_IDS, decode_span
from .stream import open_streams


_THINK_CLOSE = 154842
_OBSERVATION_STOP = 154829
_CALL_MARKERS = frozenset((154843, 154844, 154847, 154848, 154849, 154850))
_REPLY_LENGTH = 12
_REPLY_SUFFIX = (154846, 154828, 154841)
_ZERO_ID = ord("0") - 33
_NINE_ID = ord("9") - 33


class _Prefix(Sequence[int]):
    """Read-only view of the current extent of an append-only prefix."""

    __slots__ = ("_ids", "_end")

    def __init__(self, ids: list[int]):
        self._ids = ids
        self._end = len(ids)

    def __len__(self) -> int:
        return self._end

    def __getitem__(self, index):
        if isinstance(index, slice):
            return tuple(self._ids[i] for i in range(*index.indices(self._end)))
        if not -self._end <= index < self._end:
            raise IndexError(index)
        return self._ids[index % self._end]


def _turn(job: Job, ids: list[int], decode: SpanDecoder, counters: StageCounters) -> Turn:
    def ordinary(span: Sequence[int]) -> str:
        # Empty spans have no pieces to decode or charge.
        if not span:
            return ""
        remaining = job.reservations.decoded_bytes - counters.snapshot()[Counter.DECODED_BYTES]
        text = decode_span(job, span, decode, remaining)
        size = len(text)
        if not text.isascii():
            size += sum((code >= 0x80) + (code >= 0x800) + (code >= 0x10000)
                        for code in map(ord, text))
        counters.add(Counter.DECODED_BYTES, size)
        return text

    call = job.key.family == 2
    stop = ids[-1]
    if stop not in STOPS or (stop == _OBSERVATION_STOP) != call:
        raise InvalidTurn("generated turn stop")
    try:
        close = ids.index(_THINK_CLOSE)
    except ValueError as error:
        raise InvalidTurn("missing thinking close") from error
    ordinary(ids[:close])
    body = tuple(ids[close + 1:-1])
    if not call:
        if not body:
            raise InvalidTurn("missing answer")
        return Answer(ordinary(body))

    if not body or body[0] != 154843 or body[-1] != 154844:
        raise InvalidTurn("generated call framing")

    # Charge all ordinary call spans before handing any text to the typed
    # grammar. Charge each occurrence even when the IDs match an earlier span.
    decoded = {(): ""}
    start = 1
    for end, token in enumerate(body[1:], 1):
        if token < ORDINARY_IDS:
            continue
        if token not in _CALL_MARKERS:
            raise InvalidTurn("generated call delimiter")
        if start < end:
            span = body[start:end]
            decoded[span] = ordinary(span)
        start = end + 1

    def call_span(span: Sequence[int]) -> str:
        try:
            return decoded[tuple(span)]
        except KeyError as error:
            raise InvalidTurn("incomplete ordinary call span") from error

    return Call(body, call_span)


def _token_id(token: object) -> bool:
    return type(token) is int and 0 <= token < V


def _validate_reply(ids: Sequence[int]) -> None:
    if (not isinstance(ids, Sequence) or len(ids) != _REPLY_LENGTH
            or ids[0] != 154845 or tuple(ids[9:]) != _REPLY_SUFFIX):
        raise InvalidRules("generated reply frame")
    digits = ids[1:9]
    if digits[0] == _ZERO_ID or any(type(token) is not int or not _ZERO_ID <= token <= _NINE_ID
                                   for token in digits):
        raise InvalidRules("generated reply frame ticket digits")


def _history(job: Job, *, greedy: Greedy | None, decode: SpanDecoder,
             build_counters: BuildCounters | None, check_counters: StageCounters,
             claimed: Sequence[int] | None = None, claimed_value: int | None = None) -> HistoryResult:
    streams = open_streams(job)
    limits = job.reservations
    claimed_count = len(claimed) if claimed is not None else 0
    if claimed is None and greedy is None:
        raise InvalidRules("generated history requires a Greedy callback")
    if claimed is not None and not 1 <= claimed_count <= limits.output_ids:
        raise InvalidCommitment("generated history length")
    if claimed_value is not None and (type(claimed_value) is not int or claimed_value not in (0, F)):
        raise InvalidCommitment("generated history verdict")
    if (check_counters.job is not job.check_context or isinstance(check_counters, BuildCounters)
            or any(check_counters.snapshot().values())):
        raise InvalidRules("generated history requires fresh check counters for this job")
    if build_counters is not None and (
        not isinstance(build_counters, BuildCounters) or build_counters.job is not job
        or any(build_counters.snapshot().values())
    ):
        raise InvalidRules("generated history requires fresh build observations for this job")

    prefix: list[int] = []
    sink = InputSink(job, prefix.extend)
    try:
        state = generate(job, streams, sink)
        sink.finish()
    finally:
        streams.counters.observe(Counter.INPUT_IDS, sink.written)
        if build_counters is not None:
            for counter, count in streams.counters.snapshot().items():
                build_counters.observe(counter, count)
    check_counters.observe(Counter.INPUT_IDS, sink.written)
    if sink.written + _REPLY_LENGTH * (limits.turns - 1) > limits.input_ids:
        raise InvalidRules("generated longest path exceeds input ID bound")

    output: list[int] = []
    value = 0
    for turn_number in range(1, limits.turns + 1):
        check_counters.add(Counter.TURNS)
        start = len(output)
        for position in range(start, limits.output_ids):
            if claimed is None:
                assert greedy is not None
                token = greedy(_Prefix(prefix))
                if not _token_id(token):
                    raise InvalidRules("Greedy callback ID range")
            else:
                if position >= claimed_count:
                    raise InvalidCommitment("missing generated history ID")
                token = claimed[position]
                if not _token_id(token):
                    raise InvalidCommitment("generated history ID range")
                if greedy is not None:
                    chosen = greedy(_Prefix(prefix))
                    if not _token_id(chosen):
                        raise InvalidRules("Greedy callback ID range")
                    if token != chosen:
                        raise InvalidCommitment(f"Greedy history differs at ID {position}")
            output.append(token)
            prefix.append(token)
            if token in STOPS:
                break

        check_counters.add(Counter.OUTPUT_IDS, len(output) - start)
        try:
            turn = _turn(job, output[start:], decode, check_counters)
            result = check(job, turn, state, check_counters)
        except InvalidTurn:
            break

        if isinstance(result, Pass):
            value = F
            break
        if isinstance(result, Fail):
            break
        if not isinstance(result, Reply) or not isinstance(turn, Call):
            raise InvalidRules("generated turn result")
        if turn_number == limits.turns:
            raise InvalidRules("generated reply on final call")
        _validate_reply(result.ids)
        sink.write(result.ids)
        check_counters.observe(Counter.INPUT_IDS, sink.written)
        if len(output) == limits.output_ids:
            break
        state = result.state

    if claimed is not None and len(output) != claimed_count:
        raise InvalidCommitment("extra generated history IDs")
    if claimed_value is not None and claimed_value != value:
        raise InvalidCommitment("generated history verdict differs")
    return HistoryResult(value, tuple(output))


def run(job: Job, *, greedy: Greedy, decode: SpanDecoder,
        build_counters: BuildCounters | None = None, check_counters: StageCounters) -> HistoryResult:
    """Generate from a callback that returns the 03 Greedy ID for the exact prefix.

    Supply fresh check counters per endpoint. Optional build counters receive
    observations from the source-owned build counters after construction.
    """
    return _history(job, greedy=greedy, decode=decode, build_counters=build_counters,
                    check_counters=check_counters)


def replay(job: Job, ids: Sequence[int], *, decode: SpanDecoder,
           build_counters: BuildCounters | None = None, check_counters: StageCounters,
           claimed_value: int | None = None, greedy: Greedy | None = None) -> HistoryResult:
    """Rebuild the endpoint and consume the claimed output through its verdict.

    With a Greedy callback, verify each claimed ID against the earlier prefix.
    """
    if ids is None:
        raise InvalidCommitment("missing generated history")
    return _history(job, greedy=greedy, decode=decode, build_counters=build_counters,
                    check_counters=check_counters, claimed=ids, claimed_value=claimed_value)
