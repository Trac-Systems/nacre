"""Conformance and resource tests for indexed exam draws."""

from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from itertools import chain, product, repeat, zip_longest
from unittest import TestCase
from unittest.mock import patch

from .. import outcome
from ..nbe import H
from ..outcome import MAX_SCALE, Family, GenerationKey
from .api import BoundedStreams, BuildCounters, Counter, InvalidRules, Job, StageCounters
from .stream import P, S, U, _IndexedStreams, _SwapTable, open_streams
from .test_api import SEED, assert_refusal, make_job, schedule_for, settings


MAX_POPULATION = 2**32


class PrescribedStreams(_IndexedStreams):
    """Provide one already-reduced pick per stream index for family tests."""

    def __init__(
        self, job: Job, picks: Mapping[int, Iterable[int]],
    ):
        super().__init__(job)
        self._picks = {stream: iter(values) for stream, values in picks.items()}

    def word(self, stream: int, /) -> bytes:
        raise InvalidRules("prescribed streams support picks only")

    def _pick(self, stream: int, index: int, n: int) -> int:
        if stream not in self._picks:
            raise InvalidRules(f"missing prescribed stream {stream}")
        try:
            offset = next(self._picks[stream])
        except StopIteration:
            raise InvalidRules(f"missing prescribed pick ({stream}, {index})") from None
        if type(offset) is not int or not 0 <= offset < n:
            raise InvalidRules(f"prescribed pick ({stream}, {index}) outside population")
        return offset


def draw_counts(source: BoundedStreams) -> dict[int, int]:
    """Snapshot the charged indices of each used real or prescribed stream."""
    if not isinstance(source, _IndexedStreams):
        raise TypeError("draw counts require an indexed stream source")
    return {stream: count for stream, count in enumerate(source._next) if count}


@contextmanager
def record_picks():
    """Capture each stream, charged index, and population during a test build."""
    requests = []

    def recorder(pick):
        def record(source, stream, index, population):
            requests.append((stream, index, population))
            return pick(source, stream, index, population)
        return record

    with (patch.object(_IndexedStreams, "_pick", recorder(_IndexedStreams._pick)),
          patch.object(PrescribedStreams, "_pick", recorder(PrescribedStreams._pick))):
        yield requests


def assert_pick_requests(test, requests, *populations_by_stream):
    expected = ((stream, index, population)
                for stream, populations in enumerate(populations_by_stream)
                for index, population in enumerate(populations))
    for request, wanted in zip_longest(requests, expected):
        test.assertEqual(request, wanted)


def assert_protocol_work_limits(test, *families):
    """Pin each job's work grants independently of its measured family usage."""
    for family in families:
        draw_limit = 131_072 if family < 4 else 256
        limits = (
            (Counter.WORDS, draw_limit),
            (Counter.SWAP_ENTRIES, draw_limit),
            (Counter.ARITHMETIC_CELLS, None if family < 4 else 65_536),
            (Counter.SCALAR_VISITS, None if family < 4 else 1_048_576),
        )
        for level in range(8):
            job = make_job(family, level=level)
            for stage, counts in (("build", BuildCounters(job)), ("check", StageCounters(job))):
                for counter, limit in limits:
                    with test.subTest(family=family, level=level, stage=stage, counter=counter.value):
                        test.assertEqual(getattr(counts.job.reservations, counter.value), limit)
                        if stage == "build" and counter == Counter.SWAP_ENTRIES:
                            _assert_live_swap_limit(test, job, limit)
                            continue
                        record = counts.observe if counter in (
                            Counter.SWAP_ENTRIES, Counter.ARITHMETIC_CELLS,
                        ) else counts.add
                        if stage == "check" and counter in (Counter.WORDS, Counter.SWAP_ENTRIES):
                            limit = 0
                        if limit is None:
                            continue
                        if limit:
                            record(counter, limit - 1)
                            test.assertEqual(counts.snapshot()[counter], limit - 1)
                        cumulative = counter in (Counter.WORDS, Counter.SCALAR_VISITS)
                        record(counter, 1 if cumulative and limit else limit)
                        test.assertEqual(counts.snapshot()[counter], limit)
                        with test.assertRaisesRegex(InvalidRules, f"{counter.value} bound"):
                            record(counter, 1 if cumulative else limit + 1)
                        test.assertEqual(counts.snapshot()[counter], limit)


def _assert_live_swap_limit(test, job, limit):
    for entries in (limit, limit + 1):
        # A shared partner on the first two steps gives an odd slot count.
        count = (entries + 1) // 2
        far = 2**31
        picks = chain((far,), repeat(far - entries % 2, count - 1))
        streams = PrescribedStreams(job, {0: picks})
        draws = streams.distinct(0, MAX_POPULATION, count)
        counters = streams.counters
        for _ in range(count - 1):
            next(draws)
        if entries == limit:
            next(draws)
            test.assertEqual(counters.snapshot()[Counter.SWAP_ENTRIES], limit)
            draws.close()
        else:
            test.assertEqual(counters.snapshot()[Counter.SWAP_ENTRIES], limit - 1)
            with patch.object(_SwapTable, "set") as set_entry:
                with test.assertRaisesRegex(InvalidRules, "swap_entries bound"):
                    next(draws)
                set_entry.assert_not_called()
            test.assertEqual(counters.snapshot()[Counter.SWAP_ENTRIES], limit - 1)
        test.assertEqual(counters.snapshot()[Counter.WORDS], count)


class StreamTests(TestCase):
    def test_draw_source_cannot_take_a_different_jobs_counters(self):
        job = make_job(5)
        retrieval_counts = BuildCounters(make_job(3))
        with self.assertRaises(TypeError):
            source = open_streams(job, retrieval_counts)
            for _ in range(257):
                source.pick(0, 1)
        source = open_streams(job)
        self.assertIs(source.counters.job, job)
        for _ in range(256):
            source.pick(0, 1)
        with self.assertRaisesRegex(InvalidRules, "words bound"):
            source.pick(0, 1)
        self.assertEqual(source.counters.snapshot()[Counter.WORDS], 256)
        self.assertEqual(retrieval_counts.snapshot()[Counter.WORDS], 0)

    def test_stream_counts_distinguish_equal_word_totals(self):
        job = make_job(5)
        for streams_used, expected in (((0, 1), {0: 1, 1: 1}), ((0, 0), {0: 2})):
            with self.subTest(streams=streams_used):
                for source in (open_streams(job), PrescribedStreams(job, {0: (0, 0), 1: (0,)})):
                    for stream in streams_used:
                        source.pick(stream, 1)
                    self.assertEqual(source.counters.snapshot()[Counter.WORDS], 2)
                    self.assertEqual(draw_counts(source), expected)

    def test_domain_and_first_and_last_words(self):
        family = Family(3, class_=1, enabled=True)
        cases = (
            (0, False, 0, 0, "00 00000000 00 00000000",
             "cc86a4a9975816e823a0640b0175adcd4d4bde5a77bd1d76f692ba7e8c38e727"),
            (0, True, 255, 2**32 - 1, "00 ffff0700 ff ffffffff",
             "b75fea3f79097fe48407807fe857a73030dbd2b9cc26b0c0c42050575df2f592"),
            (7, True, 165, 2**17 - 1, "07 ffff0300 a5 ffff0100",
             "6b8103d982eb270996deb568c4887737bebfb3dd092e5ae8cc901f3aedca8e78"),
        )
        for level, last, stream, index, tail, digest in cases:
            with self.subTest(level=level, last=last, stream=stream, index=index):
                schedule = schedule_for(family, level=level, scale=MAX_SCALE)
                position = schedule.rows - 1 if last else schedule.bands[0].first
                job = Job(schedule, SEED, position, settings=settings())
                streams = open_streams(job)
                counters = streams.counters
                streams._next[stream] = index
                preimage = b"\x01\x00" + SEED + bytes.fromhex("0300000000000000 " + tail)
                self.assertEqual(len(preimage), 52)
                with patch.object(outcome, "H", wraps=H) as derive:
                    self.assertEqual(streams.word(stream).hex(), digest)
                    derive.assert_called_once_with("exam-generate", preimage)
                    if index == 2**32 - 1:
                        with self.assertRaisesRegex(InvalidRules, "word index"):
                            streams.word(stream)
                        self.assertEqual(derive.call_count, 1)
                self.assertEqual(counters.snapshot()[Counter.WORDS], 1)

    def test_unsupported_family_and_generator_keep_typed_refusal(self):
        for job in (make_job(3, generator=2), make_job(32)):
            assert_refusal(self, job, open_streams)

    def test_build_owns_draws_and_stream_indices_are_independent(self):
        job = make_job(17, level=7)
        build = open_streams(job)
        build_counts, check_counts = build.counters, StageCounters(job)
        first = build.word(0)
        self.assertEqual(build.pick(255, 1), 0)
        second = build.word(0)
        self.assertEqual(build.word(255), job.key.word(255, 1))
        self.assertEqual(first, job.key.word(0, 0))
        self.assertEqual(second, job.key.word(0, 1))
        self.assertEqual(build_counts.snapshot()[Counter.WORDS], 4)
        with self.assertRaises(InvalidRules):
            check_counts.add(Counter.WORDS)
        self.assertEqual(check_counts.snapshot()[Counter.WORDS], 0)

    def test_pick_uses_low_little_endian_word_and_multiply_high(self):
        job = make_job()
        streams = open_streams(job)
        counters = streams.counters
        cases = (
            (bytes(8), MAX_POPULATION, 0),
            (b"\xff" * 8, 1, 0),
            (b"\xff" * 8, 2, 1),
            (b"\xff" * 8, MAX_POPULATION - 1, MAX_POPULATION - 2),
            (b"\xff" * 8, MAX_POPULATION, MAX_POPULATION - 1),
            (b"\x01" + bytes(6) + b"\x80", MAX_POPULATION, 2**31),
        )
        for index, (low, n, expected) in enumerate(cases):
            with self.subTest(index=index):
                with patch.object(GenerationKey, "word", return_value=low + b"\xa5" * 24) as word:
                    self.assertEqual(streams.pick(0, n), expected)
                    word.assert_called_once_with(0, index)
        self.assertEqual(counters.snapshot()[Counter.WORDS], len(cases))

    def test_invalid_ranges_leave_the_stream_untouched(self):
        job = make_job()
        streams = open_streams(job)
        counters = streams.counters
        for stream in (-1, 256, True, 1.0):
            with self.subTest(stream=stream):
                with self.assertRaises(InvalidRules):
                    streams.word(stream)
                with self.assertRaises(InvalidRules):
                    streams.pick(stream, 1)
                with self.assertRaises(InvalidRules):
                    streams.distinct(stream, 1, 0)
        for population in (0, MAX_POPULATION + 1, True, 1.0):
            with self.subTest(population=population):
                with self.assertRaises(InvalidRules):
                    streams.pick(0, population)
                with self.assertRaises(InvalidRules):
                    streams.distinct(0, population, 0)
        for count in (-1, 3, True, 1.0):
            with self.subTest(count=count):
                with self.assertRaises(InvalidRules):
                    streams.distinct(0, 2, count)
        self.assertEqual(list(streams.distinct(0, 1, 0)), [])
        self.assertEqual(counters.snapshot(), dict.fromkeys(Counter, 0))
        self.assertEqual(streams.word(0), job.key.word(0, 0))
        self.assertEqual(streams.word(254), job.key.word(254, 0))

    def test_field_helpers_and_default_stream(self):
        job = make_job(4)
        streams = PrescribedStreams(
            job, {0: (0, 2, 0, 2, 3, 5), 255: (MAX_POPULATION - 1, 0, 1)},
        )
        counters = streams.counters
        self.assertEqual((U(streams, 3), P(streams, 3)), (0, 3))
        self.assertEqual([S(streams, 3) for _ in range(4)], [-3, -1, 1, 3])
        maximum = MAX_POPULATION // 2
        for b in (0, maximum + 1, True, 1.0):
            with self.subTest(b=b):
                with self.assertRaises(InvalidRules):
                    S(streams, b, 255)
        self.assertEqual(S(streams, maximum, 255), maximum)
        self.assertEqual(S(streams, maximum - 1, 255), -(maximum - 1))
        self.assertEqual(S(streams, 1, 255), 1)
        self.assertEqual(counters.snapshot()[Counter.WORDS], 9)

    def test_prescribed_source_reports_missing_and_out_of_range_picks(self):
        job = make_job(4)
        streams = PrescribedStreams(job, {2: (1,)})
        with self.assertRaisesRegex(InvalidRules, "missing prescribed stream"):
            streams.pick(0, 2)
        with self.assertRaisesRegex(InvalidRules, "outside population"):
            streams.pick(2, 1)
        with self.assertRaisesRegex(InvalidRules, "missing prescribed pick"):
            streams.pick(2, 2)

    def test_prescribed_source_refuses_raw_words_without_advancing(self):
        job = make_job(5)
        streams = PrescribedStreams(job, {0: (0, 1)})
        counters = streams.counters
        with self.assertRaises(InvalidRules):
            streams.word(0)
        self.assertEqual(draw_counts(streams), {})
        self.assertEqual(counters.snapshot()[Counter.WORDS], 0)
        self.assertEqual((streams.pick(0, 2), streams.pick(0, 2)), (0, 1))
        self.assertEqual(draw_counts(streams), {0: 2})

    def test_full_shuffle_consumes_the_last_self_swap_and_resets(self):
        job = make_job()
        streams = PrescribedStreams(job, {0: (1, 2, 1, 1, 0, 1, 2)})
        counters = streams.counters
        self.assertEqual(list(streams.distinct(0, 5, 5)), [1, 3, 0, 4, 2])
        self.assertEqual(counters.snapshot()[Counter.WORDS], 5)
        self.assertEqual(list(streams.distinct(0, 5, 2)), [1, 3])
        self.assertEqual(counters.snapshot()[Counter.WORDS], 7)
        self.assertEqual(counters.snapshot()[Counter.SWAP_ENTRIES], 5)

    def test_sparse_shuffle_matches_dense_swaps_for_small_populations(self):
        job = make_job()
        for n in range(1, 6):
            for choices in product(*(range(remaining) for remaining in range(n, 0, -1))):
                dense = list(range(n))
                for step, offset in enumerate(choices):
                    other = step + offset
                    dense[step], dense[other] = dense[other], dense[step]
                streams = PrescribedStreams(job, {0: choices})
                counters = streams.counters
                self.assertEqual(list(streams.distinct(0, n, n)), dense)
                self.assertEqual(counters.snapshot()[Counter.WORDS], n)

    def test_interleaved_permutations_share_scratch_and_release_it_on_close(self):
        job = make_job(8)
        far = 2**31
        streams = PrescribedStreams(job, {0: (far, far), 1: (far,), 2: (far,)})
        counters = streams.counters
        first = streams.distinct(0, MAX_POPULATION, 2)
        second = streams.distinct(1, MAX_POPULATION, 2)
        self.assertEqual(counters.snapshot()[Counter.WORDS], 0)
        self.assertEqual(next(first), far)
        self.assertEqual(next(second), far)
        self.assertEqual(counters.snapshot()[Counter.SWAP_ENTRIES], 4)
        second.close()
        self.assertEqual(list(streams.distinct(2, MAX_POPULATION, 1)), [far])
        self.assertEqual(next(first), far + 1)
        self.assertEqual(counters.snapshot()[Counter.SWAP_ENTRIES], 4)
        first.close()

    def test_cumulative_word_caps(self):
        for family, limit in ((3, 2**17), (31, 256)):
            with self.subTest(family=family, limit=limit):
                job = make_job(family, level=7)
                streams = open_streams(job)
                counters = streams.counters
                with self.assertRaisesRegex(InvalidRules, "words bound"):
                    streams.distinct(0, MAX_POPULATION, limit + 1)
                self.assertEqual(counters.snapshot()[Counter.WORDS], 0)
                for _ in range(limit - 1):
                    self.assertEqual(streams.pick(0, 1), 0)
                self.assertEqual(counters.snapshot()[Counter.WORDS], limit - 1)
                with self.assertRaisesRegex(InvalidRules, "words bound"):
                    streams.distinct(1, MAX_POPULATION, 2)
                self.assertEqual(list(streams.distinct(0, MAX_POPULATION, 1)),
                                 [job.key.pick(0, limit - 1, MAX_POPULATION)])
                self.assertEqual(counters.snapshot()[Counter.WORDS], limit)
                with patch.object(GenerationKey, "word") as word:
                    with self.assertRaisesRegex(InvalidRules, "words bound"):
                        streams.word(255)
                    word.assert_not_called()
                self.assertEqual(counters.snapshot()[Counter.WORDS], limit)

    def test_live_swap_caps(self):
        for family, limit in ((3, 2**17), (31, 256)):
            with self.subTest(family=family, limit=limit):
                _assert_live_swap_limit(self, make_job(family, level=7), limit)

    def test_maximum_retrieval_draw_shape(self):
        job = make_job(3, level=7)
        streams = open_streams(job)
        counters = streams.counters
        records = 512 * job.factor - 1
        ids = set()
        for ordinal in streams.distinct(0, 9_000_000, records):
            ids.add(ordinal)
            self.assertLess(streams.pick(1, 9_000_000), 9_000_000)
        self.assertEqual(len(ids), 64_511)
        self.assertLess(streams.pick(2, 64 * job.factor), 64 * job.factor)
        observed = counters.snapshot()
        self.assertEqual(observed[Counter.WORDS], 129_023)
        self.assertGreater(observed[Counter.SWAP_ENTRIES], 0)
        self.assertLessEqual(observed[Counter.SWAP_ENTRIES], 2 * records)
        # Every non-self swap introduces two distinct slots.
        streams = PrescribedStreams(job, {0: repeat(records, records)})
        self.assertEqual(sum(1 for _ in streams.distinct(0, 9_000_000, records)), records)
        self.assertEqual(streams.counters.snapshot()[Counter.SWAP_ENTRIES], 129_022)
        check_counts = StageCounters(job)
        with self.assertRaises(InvalidRules):
            check_counts.add(Counter.WORDS)
        self.assertEqual(check_counts.snapshot()[Counter.WORDS], 0)
