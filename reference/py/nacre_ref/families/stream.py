"""Indexed draws and sparse permutations for one generated job."""

from collections.abc import Iterator
from threading import Lock

from ..outcome import FamilyNotImplemented
from .api import BoundedStreams, BuildCounters, Counter, InvalidRules, Job


_U32_SIZE = 2**32
_STREAMS = 2**8
_BRANCH_SHIFTS = (24, 16, 8)
_BYTE_MASK = 255


def _check_stream(stream: int) -> None:
    if type(stream) is not int or not 0 <= stream < _STREAMS:
        raise InvalidRules("generated stream index range")


def _check_population(n: int) -> None:
    if type(n) is not int or not 1 <= n <= _U32_SIZE:
        raise InvalidRules("generated pick population range")


class _SwapTable:
    """Four byte-indexed levels with at most 256 keys per node."""

    __slots__ = ("_root",)

    def __init__(self):
        self._root = {}

    def get(self, slot: int) -> int | None:
        node = self._root
        for shift in _BRANCH_SHIFTS:
            child = node.get((slot >> shift) & _BYTE_MASK)
            if child is None:
                return None
            node = child
        return node.get(slot & _BYTE_MASK)

    def set(self, slot: int, value: int) -> None:
        node = self._root
        for shift in _BRANCH_SHIFTS:
            branch = (slot >> shift) & _BYTE_MASK
            child = node.get(branch)
            if child is None:
                child = node[branch] = {}
            node = child
        node[slot & _BYTE_MASK] = value


class _IndexedStreams:
    __slots__ = ("_key", "_counters", "_word_limit", "_next", "_live_swaps", "_build_claim")

    def __init__(self, job: Job):
        self._key = job.key
        self._counters = BuildCounters(job)
        self._word_limit = job.reservations.words
        self._next = [0] * _STREAMS
        self._live_swaps = 0
        self._build_claim = Lock()

    @property
    def counters(self) -> BuildCounters:
        return self._counters

    def claim_build(self) -> None:
        # Claim once, including if a build exits with only part of its input.
        if not self._build_claim.acquire(blocking=False) or any(self._next):
            raise InvalidRules("generated build requires a fresh draw source")

    def _take_index(self, stream: int) -> int:
        _check_stream(stream)
        index = self._next[stream]
        if index >= _U32_SIZE:
            raise InvalidRules("generated word index range")
        self._counters.add(Counter.WORDS)
        self._next[stream] = index + 1
        return index

    def word(self, stream: int, /) -> bytes:
        return self._key.word(stream, self._take_index(stream))

    def pick(self, stream: int, n: int, /) -> int:
        _check_population(n)
        return self._pick(stream, self._take_index(stream), n)

    def _pick(self, stream: int, index: int, n: int) -> int:
        return self._key.pick(stream, index, n)

    def distinct(self, stream: int, n: int, count: int, /) -> Iterator[int]:
        _check_stream(stream)
        _check_population(n)
        if type(count) is not int or not 0 <= count <= n:
            raise InvalidRules("generated distinct count range")
        if count > self._word_limit - self._counters.snapshot()[Counter.WORDS]:
            raise InvalidRules("generated job words bound")
        return self._distinct(stream, n, count)

    def _distinct(self, stream: int, n: int, count: int) -> Iterator[int]:
        swaps = _SwapTable()
        entries = 0
        try:
            for step in range(count):
                other = step + self.pick(stream, n - step)
                left = swaps.get(step)
                if other == step:
                    yield step if left is None else left
                    continue
                # Both slots remain in the table until the shuffle ends.
                right = swaps.get(other)
                added = int(left is None) + int(right is None)
                self._counters.observe(Counter.SWAP_ENTRIES, self._live_swaps + added)
                entries += added
                self._live_swaps += added
                right = other if right is None else right
                swaps.set(step, right)
                swaps.set(other, step if left is None else left)
                yield right
        finally:
            self._live_swaps -= entries


def U(streams: BoundedStreams, b: int, stream: int = 0) -> int:
    """Draw a field in 0 through b - 1."""
    return streams.pick(stream, b)


def P(streams: BoundedStreams, b: int, stream: int = 0) -> int:
    """Draw a field in 1 through b."""
    return 1 + U(streams, b, stream)


def S(streams: BoundedStreams, b: int, stream: int = 0) -> int:
    """Draw a signed field between -b and b, skipping zero."""
    if type(b) is not int or not 1 <= b <= _U32_SIZE // 2:
        raise InvalidRules("generated signed field bound")
    x = U(streams, 2 * b, stream)
    return x - b if x < b else x - b + 1


def supports_stream(family: int, generator: int) -> bool:
    return generator == 1 and 0 <= family < 32


def open_streams(job: Job) -> BoundedStreams:
    """Open the build's draw source with its own counters from the checked job."""
    if not isinstance(job, Job):
        raise InvalidRules("generated draw source requires a build job")
    if not supports_stream(job.key.family, job.key.generator):
        raise FamilyNotImplemented(job.key)
    return _IndexedStreams(job)
