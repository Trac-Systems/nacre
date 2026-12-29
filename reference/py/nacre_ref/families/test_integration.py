"""Python integration checks and an in-memory replay channel for generated jobs."""

import json
import os
import sys
from contextlib import redirect_stdout
from dataclasses import asdict, replace
from fractions import Fraction
from functools import cache
from importlib import import_module
from io import StringIO
from pathlib import Path
from unittest import TestCase, main
from unittest.mock import patch

from .. import outcome
from ..catalog import Catalog, Entry, ExamPost, QUOTAS, Source, View, blob_id, synthetic_tokens
from ..consensus import Pending
from ..edits import prune_gain
from ..exam import Draw, Scores, check_history as check_stored_history, encode_row, paired_test, read_row, score_item
from ..guards import pinned_decoder
from ..model import Model, PRODUCTION, T, V
from ..nbe import H, Reader, V1, V2, Z, list_proof, read_list_proof, root, seq, string, u8, u16, u32, u64, varint
from ..outcome import (BASE_ROWS, FACTORS, CheckedHeight, Difficulty, Family, FamilyNotImplemented,
                       GenerationKey, Observation, OutcomeDraw, Plan, Price, Registry, decode_policy1_pool,
                       policy1_pool, score_outcomes)
from ..parameters import encoded_rows, table
from ..records import Records
from ..scorer import F, Tiny, Work
from ..staging import CatalogTraversal, settings as read_settings
from ..trials import landing_start, open_trial
from ..verification import ItemResult
from . import check, generate, history
from .api import (Answer, BuildCounters, Counter, InputSink, InvalidCommitment, InvalidRules,
                  Job, StageCounters)
from .stream import open_streams
from .test_api import FAMILY_IDS, SEED, assert_refusal, make_job, settings
from .test_history import ascii_decode
from .test_stream import draw_counts


def _registry(enabled=range(32)):
    enabled = frozenset(enabled)
    return Registry(tuple(replace(f, enabled=f.id in enabled) for f in Registry.launch().families))


@cache
def _catalog():
    return Catalog(Records())


@cache
def _decoder():
    path = os.environ.get("NACRE_TOKENIZER_JSON")
    return pinned_decoder(Path(path).read_bytes()) if path else ascii_decode


@cache
def _witness(family):
    module = next(name for name, ids in FAMILY_IDS.items() if family in ids)
    return import_module(f".test_{module}", __package__).witness


def _build(job, source):
    prompt = []
    sink = InputSink(job, prompt.extend)
    state = generate(job, source, sink)
    sink.finish()
    return prompt, state


def _answer(job):
    _, state = _build(job, open_streams(job))
    return _witness(job.key.family)(job, state)


def _options(job, decode=None):
    return dict(decode=_decoder() if decode is None else decode,
                build_counters=BuildCounters(job), check_counters=StageCounters(job))


def _coordinates(key):
    return dict(generator=key.generator, family=key.family, level=key.level, ordinal=key.ordinal)


def _encoded_endpoint(endpoint):
    value, ids = endpoint
    return encode_row((value, ())), seq(map(u32, ids))


def _generated_item(comparison, position, ordinal, before, after):
    row_a, history_a = _encoded_endpoint(before)
    row_b, history_b = _encoded_endpoint(after)
    return u64(comparison) + u64(position) + u8(25) + u32(ordinal) + row_a + row_b + history_a + history_b


def _generated_item_slices(wire, output_limit):
    reader = Reader(wire)
    header = reader.uint(8), reader.uint(8), reader.uint(1), reader.uint(4)
    rows, histories = [], []
    for _ in range(2):
        start = reader.pos
        read_row(reader)
        rows.append(wire[start:reader.pos])
    for _ in range(2):
        start = reader.pos
        reader.items(lambda: reader.uint(4), output_limit, 4)
        histories.append(wire[start:reader.pos])
    reader.finish()
    return header, tuple(zip(rows, histories, strict=True))


def _threshold(se):
    active = settings()
    return active[6, "Floor"][0] + active[6, "ZScore"][0] * se


@cache
def _price(exponent, *, unit=720000000000000, service=None):
    work = Work(Model(PRODUCTION))
    return Price(work, sum(work.panel().values()), work.service(32767) if service is None else service,
                 exponent=exponent, score_unit=unit)


def _observation(family, level, successes=12):
    return Observation(family, level, (True,) * successes + (False,) * (16 - successes))


def _height_rows(start, baseline, first=144, second=144):
    return tuple(CheckedHeight(start + i, baseline if i % 144 >= 144 - count else ())
                 for i, count in enumerate([first] * 144 + [second] * 144))


def _draw_audit(job):
    """Expected charged indices per stream, in the order of the plan's audit."""
    p, f = 3 + job.key.level, job.factor
    records = 512 * f - 1
    expected = (
        (8*f,), (2*p-1, 6, 6*(p-1)), (2*p+1, 2*p, 2*p-1, 1, 2*p), (records, records, 1),
        (2*p+4, 2*p+1), (p*(p+1)//2+2*p,), (4*p+1,), (2*p+3,), (3*p+2,), (3*p,),
        (p*(p+1),), (p*p+p,), (3*p,), (8*p+1,), (4,), (p+10,), (2*p,), (6*p,), (8*p+2,),
        (p+2,), (6*p,), (p*p+p,), (6*p,), (7,), (2*p+1,), (2*p+1,), (7*p,), (p*p+9,),
        (3*p+2,), (p*p+2*p,), (2*p+6,), (4*p+1,),
    )
    return dict(enumerate(expected[job.key.family]))


def _shape_bounds(job):
    """Input and sufficient witness bounds from 05:1313–1333."""
    k, f, p = job.key.family, job.factor, 3 + job.key.level
    if k < 4:
        return ((7 + 80*f, 22), (10 + (2*p-1)*(2*p+9), 9 + 13*p + 18*(p-2)),
                (20 + 50*p, 18*p), (8192*f, 40))[k]
    output_bounds = (
        (7, max(6*(2*p+1)+2, 20*p+2, 48, 16*p+9)),
        (9, max(7+9*p, 5+7*p*(p+1)//2)),
        (13, max(12, 13*p+2)),
        (18, max(96, 6*p+18)),
        (23, max(36, 9*(p+2)+2, 8+21*p)),
        (27, max(30*p+12, 8*(2*p+1)+2, 5*p*p+2)),
        (31, max(44, 20*p+18)),
    )
    return 128 + 4*p*p, next(bound for last, bound in output_bounds if k <= last)


def replay_job(schedule, job_tuple, histories, *, decode=None):
    """Replay test-supplied (expected value, IDs, optional Greedy callback) triples.

    job_tuple is (generator, seed bytes, family, level, ordinal). The caller
    supplies the checked schedule and may provide a reference decoder. Return
    coordinates, grants, counter snapshots and any replay discrepancies.
    """
    key = GenerationKey(*job_tuple)
    coords = _coordinates(key)
    result = dict(coverage={}, endpoints=[], discrepancies=[])
    try:
        if any(type(value) is not int for value in coords.values()):
            raise InvalidCommitment("generated coordinate type")
        result["coverage"].update(coords)
        band = next((b for b in schedule.bands if (b.family.id, b.level) == (key.family, key.level)), None)
        if band is None or not 0 <= key.ordinal < band.quota:
            raise InvalidCommitment("generated coordinates outside schedule")
        job = Job(schedule, key.seed, band.first + key.ordinal, settings=settings(), claimed_key=key)
    except (InvalidCommitment, InvalidRules, Pending) as error:
        result["discrepancies"].append(dict(stage="job", error=type(error).__name__))
        return result
    result["coverage"]["position"] = job.position
    result["reservations"] = asdict(job.reservations)
    for endpoint, (value, ids, greedy) in enumerate(histories):
        opts = _options(job, decode)
        try:
            if type(value) is not int or value not in (0, F):
                raise InvalidCommitment("expected binary verdict")
            history.replay(job, ids, claimed_value=value, greedy=greedy, **opts)
        except (InvalidCommitment, InvalidRules, FamilyNotImplemented, Pending) as error:
            discrepancy = dict(endpoint=endpoint, stage="history", error=type(error).__name__)
            prefix, _, offset = str(error).rpartition(" ")
            if prefix == "Greedy history differs at ID" and offset.isascii() and offset.isdecimal():
                discrepancy["offset"] = int(offset)
            result["discrepancies"].append(discrepancy)
        result["endpoints"].append({
            stage: {counter.value: count for counter, count in opts[f"{stage}_counters"].snapshot().items()}
            for stage in ("build", "check")
        })
    if not result["endpoints"]:
        result["discrepancies"].append(dict(stage="history", error="MissingHistories"))
    return result


def _replay_stdin():
    """Read one test request per line and flush a report without echoing inputs."""
    status = 0
    for line in sys.stdin:
        try:
            request = json.loads(line)
            enabled = request["enabled"]
            if not enabled or any(type(k) is not int or not 0 <= k < 32 for k in enabled):
                raise ValueError("invalid test roster")
            registry = _registry(enabled)
            schedule = Plan(request["scale"], tuple(request["levels"])).schedule(registry)
            generator, seed, family, level, ordinal = request["job"]
            histories = ((entry["value"], entry["ids"], None) for entry in request["histories"])
            report = replay_job(schedule, (generator, bytes.fromhex(seed), family, level, ordinal), histories)
        except (KeyError, TypeError, ValueError):
            report = dict(coverage={}, endpoints=[], discrepancies=[dict(stage="request", error="InvalidRequest")])
        status |= bool(report["discrepancies"])
        print(json.dumps(report), flush=True)
    return status


class IntegrationTests(TestCase):
    def assert_shared_endpoint(self, previous, following):
        self.assertEqual(previous[1], following[0], "shared endpoint bytes differ")

    def test_fallback_decoder_uses_fixture_space_id(self):
        with patch.dict(os.environ, {"NACRE_TOKENIZER_JSON": ""}):
            decode = _decoder.__wrapped__()
        self.assertEqual(decode((220,), 1), " ")
        with self.assertRaisesRegex(ValueError, "fixture span"):
            decode((154819,), 1)

    def test_prepared_and_shadow_profiles_and_policy_zero_receipt(self):
        prepared, active = settings(False), settings()
        for profile, version, enabled in ((prepared, 6, 0), (active, 7, 1)):
            self.assertEqual(profile[6, "Version"][:3], (version,) * 3)
            self.assertEqual(profile[5, "OutcomeEnabled"][:3], (enabled, 0, 1))
            self.assertEqual(len(profile), 174)
            raw = table(active=bool(enabled))
            self.assertEqual((raw[:4], len(raw)), (b"\x01\x00\xae\x01", 11934))
            self.assertEqual(read_settings(raw), profile)
        self.assertNotEqual(H("parameters", table()), H("parameters", table(active=True)))
        version = (6, "Version")
        for malformed in ({**prepared, version: active[version]},
                          {**active, version: (7, 6, 7, active[version][3])}):
            with self.assertRaises(ValueError):
                read_settings(V1 + seq(encoded_rows(malformed)))

        draw = Draw(Z, _catalog())
        self.assertEqual((draw.wire[:2], len(draw.wire), len(draw.jobs)), (V1, 112780, 1544))
        self.assertEqual(draw.id.hex(), "beca38fd644416799e3c4e84864fabe51cf8ff23df65f40300d7205e5ac23c8d")
        self.assertEqual(score_item(draw, 0, Tiny(Model())), ((6569805123200, []), [], None))

    def test_pinned_roster_and_invalid_dispatch(self):
        registry = _registry((0, 3, 31))
        self.assertEqual([(f.id, f.generator, f.class_, f.encode()[-1]) for f in registry.families],
                         [(k, 1, int(k == 3), int(k in (0, 3, 31))) for k in range(32)])
        self.assertEqual(registry.decode_extension(registry.extension()), registry)
        catalog = _catalog()
        stored_pool = bytes.fromhex(catalog.fixture_records.items["Pool", catalog.id]["nbe"])
        active_pool = policy1_pool(stored_pool, registry)
        self.assertEqual(len(active_pool) - len(stored_pool), 403)
        self.assertEqual(decode_policy1_pool(active_pool, stored_pool, registry), registry)
        with self.assertRaises(ValueError):
            decode_policy1_pool(active_pool, stored_pool, _registry((0, 3)))
        with self.assertRaises(ValueError):
            Registry.launch().extension()
        with self.assertRaises(ValueError):
            Registry(registry.families + (registry.families[-1],))
        with self.assertRaises(ValueError):
            Registry((replace(registry.families[0], enabled=2), *registry.families[1:]))
        for offset, byte in ((19 + 8, 2), (19 + 10, 1), (19 + 11, 0)):
            raw = bytearray(registry.extension())
            raw[offset] = byte
            with self.assertRaises(ValueError):
                registry.decode_extension(bytes(raw))
        traversal = CatalogTraversal(catalog.id, catalog.suites, _decoder)
        shard, *_ = traversal.visit((30, catalog.id), stored_pool)
        shard_body = bytes.fromhex(catalog.fixture_records.items["Shard", shard[1]]["nbe"])
        problem, *_ = traversal.visit(shard, shard_body)
        body = bytes.fromhex(catalog.fixture_records.items["Problem", problem[1]]["nbe"])
        reader = Reader(body)
        reader.version(V2)
        reader.take(32)
        reader.items(lambda: reader.take(32), 4096, 32)
        offset = reader.pos
        with self.assertRaisesRegex(ValueError, "problem kind"):
            traversal.visit(problem, body[:offset] + u8(25) + body[offset + 1:])
        self.assertTrue(traversal.visit(problem, body))

        schedule = Plan(1, (0,) * 32).schedule(registry)
        with self.assertRaises(InvalidRules):
            Job(schedule, SEED, BASE_ROWS, settings=settings(False))
        key = schedule.job(SEED, BASE_ROWS)
        for change in (dict(family=1), dict(generator=2), dict(seed=Z), dict(ordinal=1)):
            with self.assertRaises(InvalidCommitment):
                Job(schedule, SEED, BASE_ROWS, settings=settings(), claimed_key=replace(key, **change))
        for family in (0, 3):
            wrong = Registry(tuple(replace(f, class_=1 - f.class_) if f.id == family else f
                                   for f in _registry((family,)).families))
            with self.assertRaises(InvalidRules):
                Job(Plan(1, (0,) * 32).schedule(wrong), SEED, BASE_ROWS, settings=settings())

        for job in (make_job(generator=2), make_job(32)):
            assert_refusal(self, job, open_streams)
            assert_refusal(self, job, history.replay, (154820,), **_options(job))
            assert_refusal(self, job, check, Answer(""), None, StageCounters(job))
        # The groundwork entry points still issue the original typed refusal.
        for function, args in ((outcome.generate, ()), (outcome.check, ((),))):
            with self.assertRaises(FamilyNotImplemented):
                function(key, *args)

    def test_generated_kind_is_rejected_by_stored_readers(self):
        text = "a" * 160
        original = text.encode()
        notices = b"CC0-1.0"
        provenance = V1 + u8(0) + string("offline fixture")
        source = Source("test", "urn:offline", "1", "CC0-1.0", "urn:offline",
                        blob_id(notices), blob_id(provenance), blob_id(original), "verbatim")
        post = ExamPost(_catalog().id, 0, source, original, notices, provenance,
                        synthetic_tokens(text), 0).priced()
        post.check_fields()
        guard = ItemResult(1, sum(QUOTAS[:17]), 17, 0, (0, []), (0, []), (154820,), (154827,))
        for control, read, kind_offset in ((post, ExamPost.read, 32), (guard, ItemResult.read, 10)):
            with self.subTest(reader=read.__qualname__):
                wire = control.encode()
                reader = Reader(wire)
                self.assertEqual(read(reader), control)
                reader.finish()
                self.assertEqual(wire[kind_offset], control.kind)
                with self.assertRaisesRegex(ValueError, "^tag$"):
                    read(Reader(wire[:kind_offset] + u8(25) + wire[kind_offset + 1:]))

    def test_band_boundaries_and_roster_changes(self):
        all_families = _registry()
        zero = (0,) * 32
        mixed = (0, 7, 0, 5) + tuple(k % 8 for k in range(4, 32))
        for enabled, levels, quota_multiplier in ((range(32), zero, 560), (range(32), mixed, 560),
                                                   ((3,), mixed, 64), ((0,), mixed, 16),
                                                   ((k for k in range(32) if k != 3), mixed, 496)):
            registry = _registry(enabled)
            for scale in (0, *(1 << bit for bit in range(14))):
                with self.subTest(scale=scale, enabled=len(registry.enabled), mixed=levels == mixed):
                    plan = Plan(scale, levels)
                    if scale == 1 and any(levels[f.id] for f in registry.enabled):
                        with self.assertRaises(ValueError):
                            plan.schedule(registry)
                        continue
                    schedule = plan.schedule(registry)
                    self.assertEqual(schedule.rows, BASE_ROWS + quota_multiplier * scale)
                    self.assertEqual(Plan.decode(plan.encode(registry), registry), plan)
                    keys = [(b.family.id, b.level) for b in schedule.bands]
                    self.assertEqual(keys, sorted(set(keys)))
                    for family in registry.enabled:
                        bands = [(b.level, b.quota, b.factor) for b in schedule.bands if b.family == family]
                        count = scale * (64 if family.id == 3 else 16)
                        d = levels[family.id]
                        expected = ([] if not scale else [(0, count, 1)] if not d
                                    else [(0, count // 2, 1), (d, count // 2, FACTORS[d])])
                        self.assertEqual(bands, expected)
                    end = BASE_ROWS
                    for b in schedule.bands:
                        self.assertEqual(b.first, end)
                        end += b.quota
                        for position, ordinal in ((b.first, 0), (end - 1, b.quota - 1)):
                            key = schedule.job(SEED, position)
                            self.assertEqual((key.generator, key.family, key.level, key.ordinal),
                                             (1, b.family.id, b.level, ordinal))
                    self.assertEqual(end, schedule.rows)
                    for position in (1543, schedule.rows):
                        with self.assertRaises(ValueError):
                            schedule.job(SEED, position)
        with self.assertRaises(ValueError):
            Plan(3, zero).schedule(all_families)
        off = _registry(k for k in range(32) if k != 3)
        plan = Plan(2, mixed)
        with self.assertRaises(ValueError):
            plan.successor(all_families, off, rules_upgrade=False)
        suspended = plan.successor(all_families, off, rules_upgrade=True)
        self.assertEqual(suspended, Plan(0, mixed))
        self.assertEqual(suspended.successor(off, all_families, rules_upgrade=True), suspended)
        for count, prefix in ((127, b"\x7f"), (128, b"\x80\x01")):
            extended = Registry(all_families.families + tuple(Family(k) for k in range(32, count)))
            grown = plan.successor(all_families, extended, rules_upgrade=True)
            self.assertEqual(grown, Plan(0, mixed + (0,) * (count - 32)))
            self.assertEqual(extended.extension()[18:18 + len(prefix)], prefix)
            raw = grown.encode(extended)
            self.assertEqual(raw[6:6 + len(prefix)], prefix)
            self.assertEqual(Plan.decode(raw, extended), grown)
        self.assertEqual(Plan(8192, (7,) * 32).schedule(all_families).score_bytes(), 41303438)

    def test_bindings_view_change_and_migration_base(self):
        base = _catalog()
        registry = _registry()
        plan = Plan(2, (1,) * 32)
        schedule = plan.schedule(registry)
        # Two branches can include the same stored problem under different posts.
        entry = Entry(H("exam-blob", b"view fixture"), H("exam-problem", b"view fixture"), [0] * 167)
        views = View(base, ((SEED, 0, entry),)), View(base, ((Z, 0, entry),))
        self.assertTrue(views[0].entries == views[1].entries)
        draws = [Draw(SEED, view) for view in views]
        recipes = [OutcomeDraw(draw.wire, plan) for draw in draws]
        self.assertNotEqual(recipes[0].id(registry), recipes[1].id(registry))
        key = schedule.job(draws[0].seed, 1544)
        self.assertEqual((key.family, key.level, key.ordinal), (0, 0, 0))
        self.assertTrue(key == schedule.job(draws[1].seed, 1544))
        a, b = [Job(schedule, draw.seed, 1544, settings=settings()) for draw in draws]
        self.assertTrue(_build(a, open_streams(a))[0] == _build(b, open_streams(b))[0])
        raw = recipes[0].encode(registry)
        self.assertEqual(len(raw), 112819)
        checked = OutcomeDraw.decode(raw, registry)
        checked.verify(draws[0].wire, plan)
        for altered, frozen in ((Draw(Z, views[0]).wire, plan), (draws[1].wire, plan),
                                (draws[0].wire, Plan(0, plan.levels))):
            with self.assertRaises(ValueError):
                checked.verify(altered, frozen)
        migration = Draw(SEED, base, migration=True)
        with self.assertRaises(ValueError):
            Draw(SEED, views[0], migration=True)
        self.assertEqual(migration.pool, base.id)
        ordinary_zero = OutcomeDraw(draws[0].wire, Plan(0, plan.levels))
        migration_zero = OutcomeDraw(migration.wire, Plan.initial(registry))
        for recipe in (ordinary_zero, migration_zero):
            actual = OutcomeDraw.decode(recipe.encode(registry), registry)
            self.assertEqual(actual.plan.levels, recipe.plan.levels)
            self.assertEqual(actual.plan.schedule(registry).rows, 1544)

    def test_equal_coordinates_distinct_seeds_and_full_call_replays(self):
        registry = _registry((2,))
        schedule = Plan(2, (0, 0, 7) + (0,) * 29).schedule(registry)
        position = schedule.bands[-1].first
        work = 16911433728
        jobs = [Job(schedule, seed, position, settings=settings(), available_build_work=work,
                    available_check_work=work) for seed in (SEED, Z)]
        first, second = jobs
        self.assertEqual(first.check_context, second.check_context)
        self.assertIsNot(first.check_context, second.check_context)
        self.assertFalse(hasattr(first.check_context.key, "seed"))
        self.assertEqual((first.reservations.build_work, second.reservations.check_work), (work, work))
        for stage in ("build", "check"):
            with self.assertRaises(InvalidRules):
                Job(schedule, SEED, position, settings=settings(), **{f"available_{stage}_work": work - 1})

        sources = [open_streams(job) for job in jobs]
        with self.assertRaises(InvalidRules):
            _build(second, sources[0])
        self.assertEqual(draw_counts(sources[0]), {})
        built = [_build(job, source) for job, source in zip(jobs, sources, strict=True)]
        self.assertTrue(built[0][0] != built[1][0])
        for job, (_, state) in zip(jobs, built, strict=True):
            self.assertIs(state.context, job.check_context)
        with self.assertRaises(InvalidRules):
            check(first, Answer(""), built[0][1], StageCounters(second))
        with self.assertRaises(InvalidRules):
            check(first, Answer(""), built[1][1], StageCounters(first))

        answers = [_witness(2)(job, state) for job, (_, state) in zip(jobs, built, strict=True)]
        self.assertTrue(answers[0] != answers[1])
        replay_sources = []

        def observe_source(job):
            source = open_streams(job)
            self.assertEqual(draw_counts(source), {})
            replay_sources.append(source)
            return source

        late_failures = [ids[:-4] + (15 + (ids[-4] - 15 + 1) % 10,) + ids[-3:] for ids in answers]
        for index in (1, 0):
            job = jobs[index]
            for expected, ids in ((F, answers[index]), (0, late_failures[index])):
                with self.subTest(seed_index=index, expected_pass=bool(expected)):
                    # Observe exact causal prefixes from Greedy generation, then check every
                    # one on replay. Scripted inputs occur in the prefixes, never in ids.
                    prefixes = []
                    scripted = iter(ids)

                    def choose(prefix):
                        prefixes.append(tuple(prefix))
                        return next(scripted)

                    created = history.run(job, greedy=choose, **_options(job))
                    self.assertTrue(created.ids == ids)
                    self.assertEqual(created.value, expected)
                    causal = iter(zip(prefixes, ids, strict=True))

                    def replay_choice(prefix):
                        prior, token = next(causal)
                        self.assertTrue(tuple(prefix) == prior)
                        return token

                    with patch.object(history, "open_streams", observe_source):
                        report = replay_job(schedule, (1, job.key.seed, 2, 7, 0),
                                            [(expected, ids, replay_choice)])
                    self.assertEqual(report["discrepancies"], [])
                    self.assertIsNone(next(causal, None))
                    self.assertNotIn(154845, ids)
                    observed = report["endpoints"][0]
                    self.assertEqual(observed["check"]["turns"], 10)
                    self.assertEqual(observed["check"]["output_ids"], len(ids))
                    self.assertEqual(observed["check"]["input_ids"], len(built[index][0]) + 108)
                    self.assertEqual(observed["check"]["words"], 0)
        self.assertEqual(len(replay_sources), 4)
        self.assertEqual(len({id(source) for source in sources + replay_sources}), 6)
        for source in sources + replay_sources:
            self.assertEqual(draw_counts(source), dict(enumerate((21, 20, 19, 1, 20))))
        for index in (0, 1):
            report = replay_job(schedule, (1, jobs[index].key.seed, 2, 7, 0),
                                [(F, answers[1 - index], None), (0, late_failures[index], None)])
            self.assertEqual(report["discrepancies"], [dict(endpoint=0, stage="history", error="InvalidCommitment")])
            self.assertEqual(report["endpoints"][1]["check"]["turns"], 10)

    def test_item_preimage_shape_and_causal_substitution(self):
        registry = _registry((0,))
        schedule = Plan(1, (0,) * 32).schedule(registry)
        job = Job(schedule, SEED, BASE_ROWS, settings=settings())
        ids = _answer(job)
        changed = (0,) + ids
        for histories, discrepancies in (
            ([(F, changed, None)], []),
            ([(F, changed, lambda prefix: ids[0])], [dict(endpoint=0, stage="history",
                                                         error="InvalidCommitment", offset=0)]),
            ([(F, (), None), (F, ids, None)], [dict(endpoint=0, stage="history", error="InvalidCommitment")]),
        ):
            report = replay_job(schedule, (1, SEED, 0, 0, 0), histories)
            self.assertEqual(report["discrepancies"], discrepancies)
        for invalid in (None, (), ids[:-1], (*ids, 0), (V,), (-1,), (True,),
                        (0,) * (job.reservations.output_ids + 1)):
            with self.assertRaises(InvalidCommitment):
                history.replay(job, invalid, claimed_value=F, **_options(job))
        with self.assertRaises(InvalidCommitment):
            history.replay(job, ids, claimed_value=0, **_options(job))
        large = make_job(0, level=7)
        cap = large.reservations.output_ids
        witness = _answer(large)
        at_cap = (0,) * (cap - len(witness)) + witness
        exhausted = (0,) * cap
        for expected, history_ids in ((F, at_cap), (0, exhausted)):
            opts = _options(large)
            history.replay(large, history_ids, claimed_value=expected, **opts)
            self.assertEqual(opts["check_counters"].snapshot()[Counter.OUTPUT_IDS], cap)
            self.assertEqual(opts["build_counters"].snapshot()[Counter.WORDS], 1008)
            self.assertEqual(large.reservations.check_work, 16911433728)

        # Wire fixtures for the policy-1 grammar. The live ItemResult and
        # Scores codecs at this base only accept the original stored panel.
        for values, expected_size in (((154820,), 49), ((0,) * 128, 1067), ((0,) * 16128, 129067)):
            position = 1 << 20
            wire = _generated_item(2, position, 7, (0, values), (0, values))
            self.assertEqual(len(wire), expected_size)
            reader = Reader(wire)
            self.assertEqual((reader.uint(8), reader.uint(8), reader.uint(1), reader.uint(4)),
                             (2, position, 25, 7))
            for _ in range(2):
                self.assertEqual((reader.uint(8), reader.varint()), (0, 0))
            for _ in range(2):
                self.assertEqual(reader.varint(), len(values))
                self.assertEqual(len(reader.take(4 * len(values))), 4 * len(values))
            reader.finish()

    def test_adjacent_items_reject_a_same_verdict_shared_history_mismatch(self):
        job = make_job(0)
        answer = _answer(job)
        failed, shared, different = (
            history.replay(job, ids, claimed_value=value, **_options(job))
            for value, ids in ((0, (154820,)), (F, answer), (F, (0, *answer)))
        )
        self.assertEqual(shared.value, different.value)
        self.assertNotEqual(shared.ids, different.ids)
        before = _generated_item(1, job.position, job.key.ordinal,
                                 (failed.value, failed.ids), (shared.value, shared.ids))
        after = _generated_item(2, job.position, job.key.ordinal,
                                (different.value, different.ids), (failed.value, failed.ids))
        _, before_slices = _generated_item_slices(before, job.reservations.output_ids)
        _, after_slices = _generated_item_slices(after, job.reservations.output_ids)
        self.assertEqual(before_slices[1][0], after_slices[0][0])
        with self.assertRaisesRegex(AssertionError, "shared endpoint bytes differ"):
            self.assert_shared_endpoint(before_slices, after_slices)

    def test_complete_panel_and_adjacent_prefixes(self):
        registry = _registry()
        plan = Plan(1, (0,) * 32)
        schedule = plan.schedule(registry)
        draw = Draw(SEED, _catalog())
        draw_id = OutcomeDraw(draw.wire, plan).id(registry)
        endpoints = (Z, bytes([1]) * 32, bytes([2]) * 32)
        self.assertEqual(schedule.rows, 2104)
        stored, scores = [], []
        for position, (kind, _, _) in enumerate(draw.jobs):
            row = (0, [0] * {9: 1, 15: 1, 16: 2}.get(kind, 0))
            ids = (154820,) if kind >= 17 else ()
            if ids:
                check_stored_history(draw, position, ids, row)
            item = ItemResult(1, position, kind, draw.ordinals[position], row, row, ids, ids)
            checked = ItemResult.read(Reader(item.encode()), check_shape=True)
            self.assertTrue(checked.encode() == item.encode())
            stored.append(u64(position) + item.encode()[10:])
            scores.append(encode_row(row))

        # Reconstruct each generated endpoint, reusing the checked middle
        # history in the next comparison.
        bindings = (u16(3) + draw_id + endpoints[0] + endpoints[1],
                    u16(3) + draw_id + endpoints[1] + endpoints[2],
                    u16(3) + draw_id + endpoints[1] + SEED)
        items = [[H("exam-result", binding + u64(comparison) + payload) for payload in stored]
                 for comparison, binding in zip((1, 2, 2), bindings, strict=True)]
        columns = [bytearray(b"".join(scores)) for _ in endpoints]
        scheduled_rows = ((band, i) for band in schedule.bands for i in range(band.quota))
        for band, i in scheduled_rows:
            position = band.first + i
            job = Job(schedule, SEED, position, settings=settings())
            k = band.family.id
            with self.subTest(family=k, level=band.level, ordinal=i):
                failed = (0, (154829 if k == 2 else 154820,))
                shared = (F, _answer(job)) if i == 0 else failed
                later = shared if k % 2 else (0, (220, *failed[1]))
                checked = [
                    history.replay(job, ids, claimed_value=value, **_options(job))
                    for value, ids in (failed, shared, later)
                ]
                column_rows = []
                for column, endpoint in zip(columns, checked, strict=True):
                    start = len(column)
                    column.extend(encode_row((endpoint.value, ())))
                    column_rows.append(bytes(column[start:]))

                alternate = checked[2]
                if position == schedule.rows - 1:
                    alternate = history.replay(job, (154827,), claimed_value=0, **_options(job))
                item_slices = []
                comparisons = ((1, 0, 1, checked[1]), (2, 1, 2, checked[2]), (2, 1, 2, alternate))
                for branch, ((comparison, left, right, endpoint_b), binding) in enumerate(
                    zip(comparisons, bindings, strict=True)
                ):
                    endpoints_for_item = (checked[left], endpoint_b)
                    pair = tuple((endpoint.value, endpoint.ids) for endpoint in endpoints_for_item)
                    wire = _generated_item(comparison, position, i, *pair)
                    header, slices = _generated_item_slices(wire, band.output_ids)
                    self.assertEqual(header, (comparison, band.first + i, 25, i))
                    for (row_bytes, history_bytes), index, endpoint in zip(
                        slices, (left, right), endpoints_for_item, strict=True
                    ):
                        self.assertEqual(row_bytes, column_rows[index])
                        self.assertEqual(history_bytes, seq(map(u32, endpoint.ids)))
                    item_slices.append(slices)
                    items[branch].append(H("exam-result", binding + wire))
                for following in item_slices[1:]:
                    self.assert_shared_endpoint(item_slices[0], following)
        for model, column in zip(endpoints, columns, strict=True):
            raw = V2 + draw_id + model + varint(schedule.rows) + column
            self.assertEqual(len(raw), schedule.score_bytes())
            r = Reader(raw, schedule.score_bytes())
            r.version(V2)
            r.take(64)
            rows = r.items(lambda: read_row(r), schedule.rows, 9)
            r.finish()
            self.assertEqual(len(rows), schedule.rows)
            self.assertTrue(all(value in (0, F) and not checks for value, checks in rows[BASE_ROWS:]))
        for ids in items:
            self.assertEqual(len(ids), schedule.rows)
        ordered = items[0] + items[1]
        self.assertEqual(len(ordered), schedule.rows * 2)
        limit = ((1 << 64) - 1) // schedule.rows
        u64(schedule.rows * limit)
        with self.assertRaises(ValueError):
            u64(schedule.rows * (limit + 1))
        digest = root(ordered)
        self.assertNotEqual(digest, root(items[1] + items[0]))
        self.assertNotEqual(digest, root([ordered[0], *ordered[2:]]))
        self.assertNotEqual(digest, root(u64(index) + item_id for index, item_id in enumerate(ordered)))
        proof = list_proof(ordered, schedule.rows)
        read_list_proof(Reader(proof), ordered[schedule.rows], digest, schedule.rows, len(ordered), (1 << 64) - 1)
        # Undo a suffix, validate another branch from the same prefix and
        # then restore the original ordered commitments.
        prefix = ordered[:schedule.rows]
        alternate = prefix + items[2]
        self.assertNotEqual(root(alternate), digest)
        self.assertEqual(root(prefix), root(items[0]))
        self.assertEqual(root(prefix + items[1]), digest)

    def test_scoring_evidence_and_retrieval_equivalents(self):
        registry = _registry()
        for scale, level, family, wins, losses, gain, se, threshold, clears in (
            (1, 0, 0, 1, 0, 524288, 524288, 4198599, False),
            (1, 0, 0, 12, 0, 6291456, 937875, 7507295, False),
            (1, 0, 0, 13, 0, 6815744, 845389, 6767407, True),
            (4, 0, 0, 32, 0, 4194304, 528433, 4231759, False),
            (4, 0, 0, 33, 0, 4325376, 528175, 4229695, True),
            (128, 5, 0, 51, 8, 352256, 43830, 354935, False),
            (128, 5, 0, 51, 7, 360448, 43412, 351591, True),
            (1, 0, 3, 32, 0, 4194304, 528433, 4231759, False),
            (1, 0, 3, 33, 0, 4325376, 528175, 4229695, True),
        ):
            with self.subTest(scale=scale, level=level, family=family, wins=wins, losses=losses):
                levels = tuple(level if f.id == family else 0 for f in registry.families)
                schedule = Plan(scale, levels).schedule(registry)
                counts = [(wins, losses, 0) if b.family.id == family else (0, 0, 0) for b in schedule.bands]
                (before, after), observed, veto = score_outcomes(schedule, (0, 0), 0, counts)
                self.assertEqual((after - before, observed, _threshold(observed), veto), (gain, se, threshold, True))
                self.assertEqual(after - before >= _threshold(observed), clears)
        schedule = Plan(1, (0,) * 32).schedule(registry)
        counts = [(8 if b.family.class_ == 1 else 2, 0, 0) for b in schedule.bands]
        (before, after), se, veto = score_outcomes(schedule, (0, 0), 0, counts)
        self.assertEqual((after - before, se, _threshold(se), veto), (33554432, 4003553, 32032719, True))

    def test_endpoint_rounding_variance_weights_and_stratum_vetoes(self):
        for registry in (_registry(), _registry((0,)), _registry(k for k in range(32) if k != 3)):
            schedule = Plan(1, (0,) * 32).schedule(registry)
            count = len(registry.enabled)
            weights = [registry.weight(f.id) for f in registry.families]
            self.assertEqual(sum(weights), Fraction(1, 16))
            self.assertTrue(all(weights[f.id] == Fraction(int(f.enabled), 16 * count)
                                for f in registry.families))
            counts = [(b.quota, 0, 0) if j == 0 else (0, 0, 0) for j, b in enumerate(schedule.bands)]
            self.assertEqual(score_outcomes(schedule, (0, 0), 9, counts),
                             ((0, round(weights[schedule.bands[0].family.id] * F)), 3, True))
            counts = [(b.quota, 0, 0) for b in schedule.bands]
            self.assertEqual(score_outcomes(schedule, (0, 0), 0, counts), ((0, F // 16), 0, True))
            counts = [(b.quota // 4, 0, 0) for b in schedule.bands]
            self.assertEqual(score_outcomes(schedule, (0, 0), 0, counts)[0], (0, F // 64))

        single = _registry((0,))
        mixed = Plan(8, (2,) + (0,) * 31).schedule(single)
        self.assertEqual([b.quota for b in mixed.bands], [64, 64])
        self.assertTrue(score_outcomes(mixed, (0, 0), 0, ((0, 1, 62), (0, 0, 0)))[2])
        self.assertFalse(score_outcomes(mixed, (0, 0), 0, ((0, 2, 0), (3, 0, 0)))[2])
        short = Plan(1, (0,) * 32).schedule(single)
        self.assertFalse(score_outcomes(short, (0, 0), 0, ((0, 1, 0),))[2])
        for bad in (((-1, 0, 0),), ((9, 2, 6),), ()):
            with self.assertRaises(ValueError):
                score_outcomes(short, (0, 0), 0, bad)

        ticks = F // 256
        ab = score_outcomes(short, (-3072000, -1024000), 0, ((1, 0, 0),))[0]
        bc = score_outcomes(short, (-1024000, 3072000), 0, ((1, 0, 1),))[0]
        ac = score_outcomes(short, (-3072000, 3072000), 0, ((2, 0, 0),))[0]
        self.assertEqual((ab, bc, ac), ((-2, ticks), (ticks, 2 * ticks + 2), (-2, 2 * ticks + 2)))
        self.assertEqual((ab[1] - ab[0]) + (bc[1] - bc[0]), ac[1] - ac[0])
        # The base and generated terms together cross a tick that either
        # independently rounded term would miss.
        third = Plan(1, (0,) * 32).schedule(_registry((0, 1, 2)))
        self.assertEqual(score_outcomes(third, (700000, 700000), 0, ((1, 0, 0), (0, 0, 0), (0, 0, 0)))[0],
                         (0, 5592406))

    def test_stored_veto_and_credit_boundaries(self):
        rows = [(0, [0] * {9: 1, 15: 1, 16: 2}.get(k, 0)) for k, quota in enumerate(QUOTAS) for _ in range(quota)]
        success = rows.copy()
        success[-1] = (F, [])
        before, after = Scores(Z, Z, rows), Scores(Z, SEED, success)
        forward, reverse = paired_test(before, after), paired_test(after, before)
        self.assertEqual((forward["D"], forward["se"], forward["guards_pass"]), (0, 0, True))
        self.assertEqual((reverse["D"], reverse["se"], reverse["guards_pass"]), (0, 0, False))
        self.assertEqual(len(before.encode()), 15756)
        schedule = Plan(0, (7,) * 32).schedule(_registry())
        self.assertEqual(score_outcomes(schedule, (0, 0), sum(reverse["variance"]), ()), ((0, 0), 0, True))
        self.assertEqual(forward["threshold"], _threshold(0))

        for quality, old, new, minimum in ((-1, 10000000, 0, 10000000), (0, 100, 100, 1000),
                                           (0, 1000, 999, 1000)):
            with self.assertRaises(ValueError):
                prune_gain(old, new, minimum, quality)
        self.assertEqual(_threshold(2), 4311)
        for credit in (4310, 4311):
            old = credit * 1281
            gain, actual_credit, low = prune_gain(old, 0, old, 0)
            self.assertEqual((gain, actual_credit, low), (credit, credit, 0))
            self.assertEqual(gain >= _threshold(2), credit == 4311)
        self.assertEqual(prune_gain(1, 1, 1, 4311), (4311, 0, 1))

    def test_step_window_boundaries_and_launch_timing(self):
        registry = _registry()
        initial = Difficulty(Plan.initial(registry), 1)
        early = initial.update(registry, 168, (), _price(1))
        second = early.update(registry, 312, _height_rows(1, ()), _price(2))
        active = second.update(registry, 456, _height_rows(145, ()), _price(3))
        self.assertEqual((early.plan.scale, second.plan.scale, active.plan.scale), (0, 0, 1))
        active = active.update(registry, 600, _height_rows(289, ()), _price(3))
        for start, landing, anchor in ((457, 474, 456), (745, 762, 744)):
            trial = open_trial(start, 0)
            self.assertEqual((trial.anchor_height, trial.b, landing_start(landing, 0)), (anchor, landing, start))
        self.assertEqual(open_trial(744, 0).anchor_height, 743)
        self.assertEqual(len(range(474, 577)), 103)
        for successes, first, second, level in (
            (11, 96, 96, 0), (12, 95, 96, 0), (12, 96, 95, 0), (12, 96, 96, 1),
        ):
            observations = _height_rows(433, (_observation(0, 0, successes),), first, second)
            with self.subTest(successes=successes, first=first, second=second):
                stepped = active.update(registry, 744, observations, _price(5))
                self.assertEqual(stepped.plan.levels, (level,) + (0,) * 31)
        self.assertEqual(stepped.plan.scale, 2)
        self.assertGreaterEqual(next(row.height for row in observations if row.regular_baseline), 474)
        with self.assertRaises(ValueError):
            active.update(registry, 743, observations, _price(5))
        for broken in (observations[1:], observations[:1] + observations[:-1]):
            with self.assertRaises(Pending):
                active.update(registry, 744, broken, _price(5))
        excluded = tuple(replace(row, regular_baseline=()) if row.height == 576 else row for row in observations)
        idle = _height_rows(433, ())
        for history_rows in (excluded, idle):
            self.assertEqual(active.update(registry, 744, history_rows, _price(5)).plan.levels,
                             active.plan.levels)
        # Only the checked baseline contributes one observation. Duplicated
        # prefixes and a 17th job are rejected by the evidence input API.
        for invalid in ((_observation(0, 0, 12),) * 2, (Observation(0, 0, (True,) * 17),)):
            with self.assertRaises(ValueError):
                active.update(registry, 744, _height_rows(433, invalid), _price(5))
        broken = replace(active, comparable_since=434)
        self.assertEqual(broken.update(registry, 744, (), _price(5)).plan.levels, active.plan.levels)
        old_starts = _height_rows(577, (_observation(0, 0),))
        self.assertEqual(stepped.update(registry, 888, old_starts, _price(7)).plan.levels, stepped.plan.levels)
        self.assertEqual(active.plan, Plan(1, (0,) * 32))
        self.assertEqual(active.update(registry, 744, observations, _price(5)), stepped)

    def test_cyclic_step_skips_costly_candidate_and_preserves_earned_levels(self):
        registry = _registry((0, 1, 3))
        zero = (0,) * 32
        initial = Difficulty(Plan(1, zero), 1, last_update=600)
        proposed = Plan(2, (1,) + zero[1:]).schedule(registry)
        base_price = _price(5)
        # Fit one short step exactly. At t=720 the long family is visited
        # first and its cost exceeds this reserve. The next short family fits.
        reserve = 4 * base_price.panel(proposed)[0] + 1073741824 + base_price.service
        unit = (reserve + 31) // 32
        exact_service = base_price.service + 32 * unit - reserve
        fits = _price(5, unit=unit, service=exact_service)
        short = _price(5, unit=unit, service=exact_service + 1)
        all_pass = tuple(_observation(k, 0) for k in (0, 1, 3))
        branch_a = initial.update(registry, 744, _height_rows(433, all_pass), fits)
        branch_b = replace(initial, last_update=888).update(registry, 1032, _height_rows(721, all_pass), fits)
        self.assertEqual(branch_a.plan, Plan(2, (1,) + zero[1:]))
        self.assertEqual(branch_b.plan, Plan(2, (0, 1) + zero[2:]))
        self.assertEqual(initial.update(registry, 744, _height_rows(433, all_pass), short).plan.levels, zero)
        self.assertEqual(initial.update(registry, 744, _height_rows(433, all_pass), fits), branch_a)

        previous = Difficulty(Plan(2, (6,) + zero[1:]), 1, last_update=600)
        capped = previous.update(registry, 744, _height_rows(433, (_observation(0, 6),)), _price(34))
        self.assertEqual(capped.plan.levels[0], 7)
        saturated = _height_rows(577, (_observation(0, 7),))
        self.assertEqual(capped.update(registry, 888, saturated, _price(34)).plan.levels[0], 7)
        cut = capped.update(registry, 888, saturated, _price(0))
        self.assertEqual(cut.plan, Plan(0, capped.plan.levels))
        self.assertEqual(cut.update(registry, 1032, _height_rows(721, ()), _price(34)).plan,
                         Plan(2, capped.plan.levels))
        off = _registry((1, 3))
        disabled = cut.successor(registry, off, rules_upgrade=True, height=888)
        self.assertEqual(disabled.plan, cut.plan)
        self.assertEqual(disabled.update(off, 1032, (), _price(34)).plan.levels[0], 7)
        enabled = disabled.successor(off, registry, rules_upgrade=True, height=1032)
        self.assertEqual(enabled.plan, cut.plan)
        self.assertEqual(enabled.comparable_since, 1032)
        self.assertEqual(registry.weight(0), Fraction(1, 48))
        self.assertEqual(off.weight(0), 0)
        self.assertEqual(capped.plan.levels[0], 7)

    def test_all_families_and_levels_build_and_check_within_bounds(self):
        registry = _registry()
        self.roster_peaks = {}
        covered = set()
        for level in range(8):
            schedule = Plan(2 if level else 1, (level,) * 32).schedule(registry)
            for band in reversed(schedule.bands):
                if band.level != level:
                    continue
                ordinal = band.quota - 1 if level else 0
                job = Job(schedule, SEED, band.first + ordinal, settings=settings())
                k = job.key.family
                with self.subTest(family=k, level=level, ordinal=ordinal):
                    source = open_streams(job)
                    prompt, state = _build(job, source)
                    ids = _witness(k)(job, state)
                    report = replay_job(schedule, (1, SEED, k, level, ordinal), [(F, ids, None)])
                    self.assertEqual(report["discrepancies"], [])
                    build, check_counts = (report["endpoints"][0][stage] for stage in ("build", "check"))
                    res = job.reservations
                    self.assertEqual((res.build_work, res.check_work), (134217728 * job.factor,) * 2)
                    self.assertLessEqual(res.input_ids + res.output_ids, T)
                    counts = _draw_audit(job)
                    self.assertEqual(draw_counts(source), counts)
                    self.assertEqual(build["words"], sum(counts.values()))
                    self.assertEqual((check_counts["words"], check_counts["swap_entries"]), (0, 0))
                    self.assertEqual((build["input_ids"], check_counts["output_ids"]), (len(prompt), len(ids)))
                    self.assertEqual(check_counts["turns"], res.turns)
                    for counter in Counter:
                        cap = getattr(res, counter.value)
                        if cap is not None:
                            self.assertLessEqual(max(build[counter.value], check_counts[counter.value]), cap)
                    input_bound, output_bound = _shape_bounds(job)
                    self.assertLessEqual(check_counts["input_ids"], input_bound)
                    self.assertLessEqual(len(ids), output_bound)
                    if k == 3:
                        self.assertEqual(len(prompt), res.input_ids)
                    covered.add((k, level))
                    peak = self.roster_peaks.setdefault(k, {})
                    for stage, observed in (("build", build), ("check", check_counts)):
                        for name, count in observed.items():
                            peak[stage, name] = max(count, peak.get((stage, name), 0))
        self.assertEqual(covered, {(k, e) for k in range(32) for e in range(8)})

    def test_stdin_replay_reports_only_coordinates_and_counters(self):
        request = dict(enabled=[0], scale=1, levels=[0] * 32, job=[1, SEED.hex(), 0, 0, 0],
                       histories=[dict(value=0, ids=[154820])])
        second = {**request, "histories": [dict(value=F, ids=[154820]), dict(value=0, ids=[154820])]}
        stdin = StringIO("\n".join(map(json.dumps, (request, second))))
        stdout = StringIO()
        with patch.object(sys, "stdin", stdin), redirect_stdout(stdout):
            self.assertEqual(_replay_stdin(), 1)
        reports = list(map(json.loads, stdout.getvalue().splitlines()))
        self.assertEqual(len(reports), 2)
        for report in reports:
            self.assertEqual(set(report), {"coverage", "endpoints", "reservations", "discrepancies"})
            self.assertEqual(report["coverage"], dict(generator=1, family=0, level=0, ordinal=0, position=1544))
        self.assertNotIn(SEED.hex(), stdout.getvalue())
        self.assertEqual(reports[0]["discrepancies"], [])
        self.assertEqual(reports[1]["discrepancies"], [dict(endpoint=0, stage="history", error="InvalidCommitment")])
        self.assertEqual(reports[1]["endpoints"][1]["check"]["turns"], 1)


if __name__ == "__main__":
    if sys.argv[1:] == ["--replay"]:
        sys.exit(_replay_stdin())
    main()
