"""Transport, retained sample proofs and bounded partial verification."""

from contextlib import contextmanager
from dataclasses import replace
from io import BytesIO
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import node_stream, proofs, service, verification
from reference.py.nacre_ref.capacity import edit_limits
from reference.py.nacre_ref.consensus import Body, Pending, V6, V7
from reference.py.nacre_ref.exam import Draw
from reference.py.nacre_ref.nbe import H, MAX_U64, V1, V2, Z, Reader, blob, option, seq, u8, u16, u32, u64
from reference.py.nacre_ref.node_jobs import JobExecution
from reference.py.nacre_ref.node_rows import RowLayout
from reference.py.nacre_ref.records import transport_id
from reference.py.tests.checkpoints import fake_work
from reference.py.tests import test_node_signing as signing
from reference.py.tests import test_node_framing as framing
from reference.py.tests import test_node_ordered_commitments as committed
from reference.py.tests import test_node_job_execution as execution


DOMAIN = service.route(framing.NET, framing.GENESIS)
PART = node_stream.PART_BYTES


def inventory(kind, wire, digest=None, domain=DOMAIN):
    return service.Inventory(domain[:8], kind, transport_id(kind, wire) if digest is None else digest, len(wire))


def inv_wire(inv):
    return V1 + inv.net + u8(inv.kind) + inv.id + u64(inv.length)


def query_wire(query):
    return V1 + u64(query.request) + u8(query.kind) + query.anchor + query.key + u64(query.index)


def reply(query, wire):
    return service.ProofReply(query, inventory(query.kind, wire), wire)


def synthetic_leaf(index, count, *, histories=1, value=0, token=0):
    """Construct an exact path without materializing the other subtrees."""
    draw, before, after = (H("exam-items", bytes([i])) for i in range(3))
    history = seq(u32(token) for _ in range(histories))
    raw = u64(9) + u64(MAX_U64 - 1) + u8(25) + u32(0) + u64(value) + b"\x00"
    raw += u64(0) + b"\x00" + history * 2
    prefix = u16(3) + draw + before + after
    digest = H("merkle-leaf", H("exam-result", prefix + raw))
    pos, width, siblings = index, count, []
    while width > 1:
        if pos ^ 1 < width:
            sibling = H("merkle-leaf", u64(len(siblings)))
            siblings.append(sibling)
            digest = H("merkle-node", sibling + digest if pos & 1 else digest + sibling)
        pos, width = pos // 2, (width + 1) // 2
    head = framing.header(V7 + bytes(5), item_count=count, item_root=digest)
    proof = u16(3) + head.id + raw + V1 + u64(index) + u64(count) + seq(siblings, 64)
    wire = V2 + head.id + draw + before + after + u64(MAX_U64) + u64(MAX_U64) + seq((proof,), 31)
    return head, proof, wire


class Transport(TestCase):
    def test_signed_block_and_training_owners_in_both_columns(self):
        signing.SigningHistory.setUpClass()
        fixture = signing.SigningHistory()
        domain = service.route(signing.NET, framing.GENESIS)
        for policy in (0, 1):
            context = fixture.start(policy)
            commit = fixture.commit(context)
            reveal = fixture.reveal(commit)
            tx = fixture.payment(policy)
            signed = tx.signed(fixture.actor, fixture.payer)
            options = dict(commit_limits=lambda start: (edit_limits(context.capacity), 0))
            for kind, family, wire, digest in (
                (8, "commits", commit.encode(), commit.id), (9, "reveals", reveal.encode(), reveal.id),
                (13, "txs", signed, H("transport-object", V1 + b"\x0d" + signed)),
                (14, None, tx.encode(), tx.id),
            ):
                with self.subTest(policy=policy, kind=kind):
                    inv = inventory(kind, wire, digest, domain)
                    service.check_transport_object(inv, wire, domain, policy=policy, **options)
                    with self.assertRaisesRegex(ValueError, "historical object version"):
                        service.check_transport_object(inv, wire, domain, policy=1 - policy, **options)
                    with self.assertRaisesRegex(ValueError, "object digest"):
                        service.check_transport_object(replace(inv, id=Z), wire, domain, policy=policy, **options)
                    if family is not None:
                        raw = V1 + inv_wire(inv) + option(blob(wire))
                        self.assertEqual(service.proof_gossip(raw, domain, family, policy=policy, **options),
                                         (inv, wire))
        old = framing.header(Body().encode(), version=V6)
        newer_domain = DOMAIN[:4] + u32(1) + DOMAIN[8:]
        for kind, wire, digest in ((5, old.encode(), old.id), (6, Body().encode(), old.body_id)):
            inv = inventory(kind, wire, digest, newer_domain)
            service.check_transport_object(inv, wire, newer_domain, policy=0, header=old)
            with self.assertRaisesRegex(ValueError, "historical object version"):
                service.check_transport_object(inv, wire, newer_domain, policy=1, header=old)
            if kind == 5:
                with self.assertRaisesRegex(ValueError, "object domain"):
                    service.check_transport_object(inv, wire, newer_domain, policy=0)
        old_context = fixture.start(0)
        commit = fixture.commit(old_context)
        newer = service.route(signing.NET[:4] + u32(1), framing.GENESIS)
        prior = replace(old, net=signing.NET)
        inv = inventory(8, commit.encode(), commit.id, newer)
        service.check_transport_object(inv, commit.encode(), newer, policy=0, header=prior,
                                       commit_limits=lambda _: (edit_limits(old_context.capacity), 0))
        with self.assertRaisesRegex(ValueError, "gossip domain"):
            service.proof_gossip(V1 + inv_wire(inv) + option(blob(commit.encode())), newer, "commits",
                                 policy=0, header=prior)
        active, _, _ = synthetic_leaf(0, 1544)
        wire = active.encode()
        inv = inventory(5, wire, active.id)
        self.assertEqual(service.proof_gossip(V1 + inv_wire(inv) + option(blob(wire)), DOMAIN, "blocks",
                                              policy=1, pins=framing.PINS),
                         (inv, wire))

    def test_inline_bulk_and_mandatory_length(self):
        for histories, expected in ((62, 2638), (63, 2646), (64, 2654)):
            head, proof, _ = synthetic_leaf(0, MAX_U64, histories=histories)
            self.assertEqual(len(proof), expected)
            inv = inventory(70, proof)
            bulk = V1 + inv_wire(inv) + option(None)
            self.assertEqual(service.proof_gossip(bulk, DOMAIN, "disputes", policy=1), (inv, None))
            inline = V1 + inv_wire(inv) + option(blob(proof))
            if inv.length <= 2648:
                self.assertEqual(service.proof_gossip(inline, DOMAIN, "disputes", policy=1), (inv, proof))
            else:
                with self.assertRaisesRegex(ValueError, "length"):
                    service.proof_gossip(inline, DOMAIN, "disputes", policy=1)
                with self.assertRaisesRegex(ValueError, "historical dispute size"):
                    service.proof_gossip(bulk, DOMAIN, "disputes", policy=0)
            service.check_transport_object(inv, proof, DOMAIN, policy=1, header=head)
            with self.assertRaisesRegex(ValueError, "download length"):
                service.Download(DOMAIN, Z, 70, inv.id, None, 131168)
            copy = service.Download(DOMAIN, Z, 70, inv.id, inv.length, 131168)
            request = copy.get(1, 0)
            for length in (expected - 1, expected, expected + 1):
                get = replace(request, length=length)
                response = service.RouteMessage(1, 1, 1, DOMAIN, Z, service.Data(get, expected, proof))
                if length != expected:
                    with self.assertRaisesRegex(ValueError, "data echo"):
                        copy.accept(request, response)
                    self.assertIsNone(copy.finish())
                else:
                    copy.accept(request, response)
                    self.assertEqual(copy.finish(), proof)
                    copy.parts.clear()
        for kind in (70, 71, 72, 73, 74, 75):
            query = service.Find(1, kind, Z, service.SINGLE_ROW, 0)
            if kind == 72:
                self.assertEqual(service._find(Reader(query_wire(query))), query)
            else:
                with self.assertRaisesRegex(ValueError, "find selector"):
                    service._find(Reader(query_wire(query)))

        head, proof, _ = synthetic_leaf(0, MAX_U64, histories=16128)
        self.assertEqual(len(proof), 131168)
        for wire in (proof[:-1], proof, proof + b"\x00"):
            inv = inventory(70, wire)
            if wire == proof:
                service.check_transport_object(inv, wire, DOMAIN, policy=1, header=head)
            else:
                with self.assertRaises(ValueError):
                    service.check_transport_object(inv, wire, DOMAIN, policy=1, header=head)

    def test_contextless_absolute_membership_and_independent_echo_and_locator(self):
        count = 65544
        for index in (65535, 65536, 65537, count - 1, MAX_U64 - 1):
            with self.subTest(index=index):
                actual_count = count if index < count else MAX_U64
                head, _, wire = synthetic_leaf(index, actual_count)
                query = service.Find(1, 72, head.id, service.SINGLE_ROW, index)
                answer = reply(query, wire)
                found = (query, answer.inventory)
                self.assertIsNone(service.sample_download(query, (query, None), DOMAIN, Z, len(wire)))
                with self.assertRaisesRegex(ValueError, "sample byte budget"):
                    service.sample_download(query, found, DOMAIN, Z, len(wire) - 1)
                copy = service.sample_download(query, found, DOMAIN, Z, len(wire))
                self.assertIsNone(service.ProofReply.from_download(query, answer.inventory, copy))
                get = copy.get(1, 0)
                data = service.Data(get, len(wire), wire)
                copy.accept(get, service.RouteMessage(1, 1, 1, DOMAIN, Z, data))
                self.assertEqual(service.ProofReply.from_download(query, answer.inventory, copy), answer)
                self.assertEqual(service._sample_wire(query, answer, DOMAIN, len(wire)), wire)
                item, = verification.comparison_membership(wire, head, index, single=True)
                self.assertEqual(item.position, MAX_U64 - 1)
                with self.assertRaisesRegex(ValueError, "found echo"):
                    service._sample_wire(query, replace(answer, query=replace(query, index=index - 1)), DOMAIN, len(wire))
                with self.assertRaisesRegex(ValueError, "sample digest"):
                    service._sample_wire(query, replace(answer, inventory=replace(answer.inventory, id=Z)), DOMAIN, len(wire))
                with self.assertRaisesRegex(ValueError, "sample inventory"):
                    service._sample_wire(query, replace(answer, inventory=replace(answer.inventory, net=Z[:8])), DOMAIN, len(wire))
                with self.assertRaisesRegex(ValueError, "sample byte budget"):
                    service._sample_wire(query, answer, DOMAIN, len(wire) - 1)
                for invalid in (index - 1, index + 1):
                    with self.assertRaises(ValueError):
                        verification.comparison_membership(wire, head, invalid, single=True)
                for malformed in (wire[:-1], wire + b"\x00"):
                    with self.assertRaises(ValueError):
                        verification.comparison_membership(malformed, head, index, single=True)
        for field in (dict(value=(1 << 32) + 1), dict(token=verification.V), dict(histories=0)):
            head, _, wire = synthetic_leaf(65536, count, **field)
            with self.assertRaises(ValueError):
                verification.comparison_membership(wire, head, 65536, single=True)


class RetainedServing(TestCase):
    @classmethod
    def setUpClass(cls):
        with fake_work():
            committed.PackageCommitments.setUpClass()
        cls.fixture = committed.PackageCommitments()

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.capacity = node_stream.Resources(2 << 30, 32 << 20, 10)
        self.pool = node_stream.Reservations(lambda: self.capacity, directory.name, chunk_bytes=4096)
        self.fixture.resources = self.pool
        self.fixture.lookups = []
        self.fixture.copies = {H("edit-payload", self.fixture.payload): self.fixture.payload}

    @contextmanager
    def retained(self, *, jobs=None, pairs=None, columns=None, draw=None):
        pairs = self.fixture.pairs if pairs is None else pairs
        draw = self.fixture.draw if draw is None else draw
        endpoints = (pairs[0].before.id, *(p.after.id for p in pairs))
        with fake_work():
            raw, head, items, ids = self.fixture.landing(pairs=pairs, columns=columns, endpoints=endpoints, draw=draw.id)
        with self.fixture.package(raw, head, draw.schedule) as package:
            table = verification.Policy1ItemTable.read_package(package, head, pairs, jobs=jobs)
            yield head, package, table, items, ids

    def test_2104_rows_in_68_pages_and_one_body_scan(self):
        draw = self.fixture.fixture.draw(tuple(range(32)))
        pair = replace(self.fixture.pairs[0], draw=draw)
        with JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(), resources=self.pool) as jobs:
            column = tuple(pair.produce(jobs))
            self.assertEqual(len(column), 2104)
            with self.retained(jobs=jobs, pairs=(pair,), columns=(column,), draw=draw) as retained:
                head, package, table, _, ids = retained
                raw_items = tuple(item.encode(draw=draw) for item in column)
                meter = [0, 0, 0]
                read = package.ranges.body.source.read_at

                def measured(offset, length):
                    meter[0] += 1
                    meter[1] += length
                    meter[2] = max(meter[2], length)
                    return read(offset, length)

                with (patch.object(package.ranges.body.source, "read_at", new=measured),
                      patch.object(jobs, "scorer", wraps=jobs.scorer) as score,
                      proofs.ComparisonProofs.open(head, table, self.pool) as archive):
                    build = tuple(meter)
                    pages, assembled = [], []
                    for first in range(0, 2104, 31):
                        request = service.Find(1, 72, head.id, Z, first)
                        result = service.serve_sample(request, DOMAIN, archive)
                        wire = service._sample_wire(request, result, DOMAIN, 4194304)
                        rows = verification.comparison_membership(wire, head, first, context=archive.context)
                        pages.append((len(wire), len(rows)))
                        assembled.extend(rows)
                    sampled = meter[1] - build[1]
                    self.assertEqual((len(pages), pages[-1][1]), (68, 27))
                    self.assertTrue(all(length == 31 for _, length in pages[:-1]))
                    self.assertEqual(tuple(assembled), column)
                    row_bytes = sum(map(len, raw_items))
                    self.assertEqual(sampled, row_bytes)
                    self.assertLessEqual(build[1], 2 * row_bytes)
                    self.assertLessEqual(meter[2], self.pool.chunk_bytes)
                    self.assertEqual(service.comparison_preflight(archive.layout, head.item_count, execution.SETTINGS),
                                     (1607212, 300647710720))
                    for i in (0, 1, 2102, 2103):
                        exact = u16(3) + head.id + raw_items[i] + committed.direct_branch(ids, i)
                        self.assertEqual(archive.item(i), exact)
                        wire = archive.get(i, single=True)
                        self.assertEqual(verification.comparison_membership(wire, head, i, single=True), (column[i],))
                    for i, length in ((2072, 31), (2073, 31), (2074, 30), (2103, 1)):
                        self.assertEqual(len(verification.comparison_membership(
                            archive.get(i), head, i, context=archive.context)), length)
                    for i in (-1, 2104, 2105, MAX_U64 + 1):
                        with self.assertRaisesRegex(ValueError, "item index|comparison selector"):
                            archive.get(i)
                    original = archive.get(0)
                    self.assertEqual(original[146], 31)
                    for declared in (30, 31, 32):
                        wire = original[:146] + u8(declared) + original[147:]
                        if declared == 31:
                            self.assertEqual(verification.comparison_membership(
                                wire, head, 0, context=archive.context), column[:31])
                        else:
                            with self.assertRaisesRegex(ValueError, "comparison row count|length"):
                                verification.comparison_membership(wire, head, 0, context=archive.context)
                    duplicate = original[:146] + seq((archive.item(0), archive.item(0), *archive._items(2, 29)))
                    with self.assertRaisesRegex(ValueError, "item position"):
                        verification.comparison_membership(duplicate, head, 0, context=archive.context)
                    score.assert_not_called()
                    print(f"P19 I/O build={build} row_bytes={row_bytes} page_bytes={sum(n for n, _ in pages)}")

    def test_later_page_failure_and_clean_retry_keep_the_same_selection(self):
        with (JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(), resources=self.pool) as jobs,
              self.retained(jobs=jobs) as retained):
            head, package, table, _, _ = retained
            with (proofs.ComparisonProofs.open(head, table, self.pool) as compare,
                  proofs.PartProofs.open(head, package, self.pool) as parts):
                calls, entropy = [], []

                def choose(bound):
                    entropy.append((bound, len(calls)))
                    return bound - 1

                def fetch(query, maximum):
                    calls.append((query.kind, query.index, maximum))
                    return service.serve_sample(query, DOMAIN, parts if query.kind == 71 else compare)

                sampler = service.PartialSampler(head, DOMAIN, ("archive-a", "archive-b"), self.pool,
                                                 context=compare.context, jobs=jobs, randbelow=choose)
                first = compare.layout.rows

                def fault(query, maximum, mode):
                    result = fetch(query, maximum)
                    if query.kind != 72 or query.index != first + 31:
                        return result
                    if mode == "missing":
                        return None
                    if mode == "disagree":
                        raise Pending("archive disagreement")
                    if mode == "bytes":
                        return replace(result, inventory=replace(result.inventory, length=maximum + 1))
                    if mode == "context":
                        data = result.wire[:34] + Z + result.wire[66:]
                    elif mode == "repeat":
                        data = compare.get(first)
                    else:
                        data = compare.get(first + 32)
                    return reply(query, data)

                with (patch.object(jobs, "scorer", wraps=jobs.scorer) as scorer,
                      patch.object(jobs, "check_endpoint", wraps=jobs.check_endpoint) as history):
                    clean_debit = tuple(self.pool._used)
                    for mode, error, stage in (("missing", Pending, "missing requested sample"),
                                               ("disagree", Pending, "archive disagreement"),
                                               ("context", ValueError, "comparison context"),
                                               ("bytes", ValueError, "sample byte budget"),
                                               ("repeat", ValueError, "comparison range"),
                                               ("gap", ValueError, "comparison range")):
                        calls.clear()
                        with self.assertRaisesRegex(error, stage):
                            sampler.run(lambda query, maximum: fault(query, maximum, mode))
                        self.assertEqual(tuple(self.pool._used), clean_debit)
                        self.assertEqual([i for k, i, _ in calls if k == 72], [first, first + 31])
                        scorer.assert_not_called()
                        history.assert_not_called()
                    calls.clear()
                    report = sampler.run(fetch)
                    self.assertEqual(report.mode, "comparison")
                    self.assertTrue(report.context_checked)
                    self.assertIsNotNone(report.statistics)
                    self.assertEqual(report.scores, "unchecked")
                    scorer.assert_not_called()
                    self.assertEqual(history.call_count, 2 * (32 + 16))
                self.assertEqual(entropy, [(2, 0)])
                limits = [maximum for k, _, maximum in calls if k == 72]
                self.assertEqual(limits[0] - limits[-1], report.comparison_bytes - len(compare.get(calls[-1][1])))
                self.assertEqual(report.response_bytes, report.comparison_bytes + len(parts.get(0)))
                self.assertEqual(service.SAMPLE_BYTES, 21005184)
                self.assertTrue(all(k == 71 or i >= first for k, i, _ in calls))

    def test_partial_fallback_budget_context_and_no_reroll(self):
        with (JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(), resources=self.pool) as jobs,
              self.retained(jobs=jobs) as retained):
            head, package, table, _, _ = retained
            with (proofs.ComparisonProofs.open(head, table, self.pool) as compare,
                  proofs.PartProofs.open(head, package, self.pool) as parts):
                _, cost = service.comparison_preflight(compare.layout, head.item_count, execution.SETTINGS)
                self.assertEqual(cost, 8589934592)
                for allowance, expected in ((cost - 1, "membership-only"), (cost, "comparison"),
                                            (cost + 1, "comparison")):
                    settings = dict(execution.SETTINGS)
                    settings[6, "CheckBudget"] = (allowance, *settings[6, "CheckBudget"][1:])
                    with JobExecution.for_test(settings, tokenizer=execution.tokenizer(), resources=self.pool) as limited:
                        sampler = service.PartialSampler(head, DOMAIN, ("archive",), self.pool, settings=settings,
                                                         context=compare.context, jobs=limited, randbelow=lambda n: n - 1)
                        indices = []

                        def fetch(query, maximum):
                            if query.kind == 72:
                                indices.append((query.key, query.index))
                            return service.serve_sample(query, DOMAIN, parts if query.kind == 71 else compare)

                        report = sampler.run(fetch)
                        self.assertEqual(report.mode, expected)
                        self.assertEqual((report.scores, report.score_checks), ("unchecked", 0))
                        if expected == "membership-only":
                            self.assertEqual(indices, [(service.SINGLE_ROW, head.item_count - 1)])
                            self.assertIsNone(report.statistics)
                        else:
                            self.assertGreater(len(indices), 1)
                            self.assertIsNotNone(report.statistics)

                for context in (None, replace(compare.context, draw=replace(compare.context.draw, schedule=None))):
                    choices, queries = [], []

                    def choose(bound):
                        choices.append(bound)
                        return bound - 1

                    sampler = service.PartialSampler(head, DOMAIN, ("archive",), self.pool, context=context,
                                                     jobs=jobs, randbelow=choose)

                    def absent(query, maximum):
                        if query.kind == 71:
                            return service.serve_sample(query, DOMAIN, parts)
                        queries.append(query)
                        return None

                    with self.assertRaisesRegex(Pending, "missing requested sample"):
                        sampler.run(absent)
                    with (patch.object(jobs, "scorer", wraps=jobs.scorer) as score,
                          patch.object(jobs, "check_endpoint", wraps=jobs.check_endpoint) as history):
                        report = sampler.run(fetch)
                        score.assert_not_called()
                        history.assert_not_called()
                    self.assertEqual(choices, [head.item_count])
                    self.assertEqual((queries[0].index, queries[0].key), (head.item_count - 1, service.SINGLE_ROW))
                    self.assertEqual(indices[-1], (service.SINGLE_ROW, queries[0].index))
                    self.assertEqual((report.mode, report.context_checked, report.statistics),
                                     ("membership-only", False, None))
                    self.assertEqual(report.archives, ("archive",))
                    self.assertIn("scores", report.skipped)

    def test_model_replay_starts_after_complete_pages_and_zero_bond_replays_all(self):
        draw = self.fixture.fixture.draw((10,), scale=0)
        pair = replace(self.fixture.pairs[0], draw=draw, after=self.fixture.before)
        with JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(), resources=self.pool) as jobs:
            column = tuple(pair.produce(jobs))
            with self.retained(jobs=jobs, pairs=(pair,), columns=(column,), draw=draw) as retained:
                bonded, package, table, _, _ = retained
                for bond in (1, 0):
                    head = bonded if bond else replace(bonded, bond=0, score_auth=None)
                    with (proofs.ComparisonProofs.open(head, table, self.pool) as compare,
                          proofs.PartProofs.open(head, package, self.pool) as parts):
                        events = []

                        def choose(bound):
                            events.append(("entropy", bound))
                            return 0

                        def fetch(query, maximum):
                            events.append(("fetch", query.kind, query.index))
                            return service.serve_sample(query, DOMAIN, parts if query.kind == 71 else compare)

                        sampler = service.PartialSampler(head, DOMAIN, ("archive",), self.pool,
                                                         context=compare.context, jobs=jobs, randbelow=choose,
                                                         models={pair.before.id: pair.before},
                                                         scorer_definition=pair.scorer_definition)
                        with patch.object(jobs, "matches_endpoint", wraps=jobs.matches_endpoint) as score:
                            report = sampler.run(fetch)
                            expected = 49 if bond else 1544
                            self.assertEqual(score.call_count, 2 * expected)
                            self.assertEqual((report.scores, report.score_checks),
                                             ("sampled" if bond else "complete", expected))
                        last_page = max(i for i, event in enumerate(events) if event[0] == "fetch")
                        self.assertEqual(events[0], ("entropy", 1))
                        self.assertEqual(len(events) > last_page + 1, bool(bond))
                        if bond:
                            draws = []

                            def fail_after_selection(bound):
                                draws.append(bound)
                                return 0 if len(draws) == 1 else None

                            sampler = service.PartialSampler(
                                head, DOMAIN, ("archive",), self.pool, context=compare.context,
                                jobs=jobs, randbelow=fail_after_selection,
                                models={pair.before.id: pair.before},
                                scorer_definition=pair.scorer_definition,
                            )
                            for _ in range(2):
                                with self.assertRaisesRegex(Pending, "sample randomness"):
                                    sampler.run(fetch)
                            self.assertEqual(len(draws), 2)

    def test_byte_refusal_precedes_comparison_request(self):
        draw = self.fixture.fixture.draw((3,), scale=16, level=7)
        layout = RowLayout(draw)
        head = framing.header(V7 + bytes(5), item_count=layout.rows, item_root=Z)
        context = verification.ComparisonContext(head.id, draw, (Z, Z))
        size, work = service.comparison_preflight(layout, head.item_count, execution.SETTINGS)
        self.assertGreater(size, 4194304)
        self.assertLess(work, execution.SETTINGS[6, "CheckBudget"][0])
        choices = []
        with JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(), resources=self.pool) as jobs:
            sampler = service.PartialSampler(head, DOMAIN, ("archive",), self.pool, context=context, jobs=jobs,
                                             randbelow=lambda n: choices.append(n) or 0)
            with patch.object(jobs, "require_tokenizer", wraps=jobs.require_tokenizer) as tokenizer:
                _, index, mode, size, _, _ = sampler._select()
                tokenizer.assert_not_called()
        self.assertEqual((choices, index, mode, size), ([layout.rows], 0, "membership-only", 131315))

    def test_part_digest_and_location_from_retained_body(self):
        raw = Body().encode()
        header = framing.header(raw, version=V6)
        with (self.fixture.package(raw, header, None) as package,
              proofs.PartProofs.open(header, package, self.pool) as archive):
            proof = archive.get(0)
            self.assertEqual(proof, V1 + header.id + blob(raw) + V1 + u64(0) + u64(1) + b"\x00")
            self.assertEqual(proofs.verify_part_proof(proof, header, 0), raw)
            for size in (6, 7, 8):
                if size == 7:
                    continue
                wire = V1 + header.id + blob(bytes(size)) + proof[-19:]
                with self.assertRaisesRegex(ValueError, "part length"):
                    proofs.verify_part_proof(wire, header, 0)
            for index in (-1, 1):
                with self.assertRaisesRegex(ValueError, "part index"):
                    archive.get(index)
            with self.assertRaisesRegex(ValueError, "list proof"):
                proofs.verify_part_proof(proof[:35] + b"\xff" + proof[36:], header, 0)

    def test_part_split_over_body_and_detached_payload(self):
        draw, pair = self.fixture.draw, self.fixture.pairs[0]
        original = self.fixture.payload
        self.addCleanup(setattr, self.fixture, "payload", original)
        for delta in (-1, 0, 1):
            payload = original + bytes(PART - len(original))
            self.fixture.payload = payload
            with fake_work():
                raw, _, _, _ = self.fixture.landing(pairs=(pair,), columns=self.fixture.columns[:1],
                                                     endpoints=self.fixture.endpoints[:2], draw=draw.id)
            payload = payload[:PART + delta - len(raw)]
            self.fixture.payload = payload
            self.fixture.copies = {H("edit-payload", payload): payload}
            with fake_work():
                raw, head, _, _ = self.fixture.landing(pairs=(pair,), columns=self.fixture.columns[:1],
                                                       endpoints=self.fixture.endpoints[:2], draw=draw.id)
            with (self.fixture.package(raw, head, draw.schedule) as package,
                  proofs.PartProofs.open(head, package, self.pool) as archive):
                whole = raw + payload
                self.assertEqual((len(whole), head.package_bytes), (PART + delta,) * 2)
                self.assertEqual(proofs.verify_part_proof(archive.get(0), head, 0), whole[:PART])
                if delta == 1:
                    self.assertEqual(proofs.verify_part_proof(archive.get(1), head, 1), whole[-1:])
                    with self.assertRaises(ValueError):
                        proofs.verify_part_proof(archive.get(0), head, 1)
                else:
                    with self.assertRaisesRegex(ValueError, "part index"):
                        archive.get(1)

    def test_part_draws_are_distinct_and_independent_of_comparison_availability(self):
        for count in (15, 16, 17):
            head = replace(framing.header(V7 + bytes(5)), package_bytes=count * PART)
            draws = []
            sampler = service.PartialSampler(head, DOMAIN, ("archive",), self.pool,
                                             randbelow=lambda n: draws.append(n) or 1)
            parts, index, mode, _, _, _ = sampler._select()
            self.assertEqual((len(parts), len(set(parts))), (min(count, 16),) * 2)
            self.assertEqual((index, mode), (None, "parts-only"))
            self.assertEqual(draws, list(range(count, 1, -1)) if count == 17 else [])
            if count == 17:
                self.assertEqual(parts, tuple(range(1, count)))

    def test_retained_public_evidence_through_bulk_and_historical_owner(self):
        with (JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(), resources=self.pool) as jobs,
              self.retained(jobs=jobs) as retained):
            head, package, table, _, _ = retained
            with proofs.ComparisonProofs.open(head, table, self.pool) as archive:
                index = head.item_count - 1
                query = service.Find(1, 70, head.id, Z, index)
                response = service.serve_sample(query, DOMAIN, archive)
                history = service.DisputedHistory(DOMAIN, head.id)
                history.expect_body(head.body_id)
                history.expect_evidence(response.inventory, query=query)
                raw_body = b"".join(package.ranges.body.chunks())
                for kind, wire, digest in ((70, response.wire, response.inventory.id),
                                           (6, raw_body, head.body_id), (5, head.encode(), head.id)):
                    copy = service.Download(DOMAIN, Z, kind, digest, len(wire), head.package_bytes + 3997)
                    expected = copy.get(kind, 0)
                    data = service.Data(expected, len(wire), wire)
                    copy.accept(expected, service.RouteMessage(1, 1, kind, DOMAIN, Z, data))
                    self.assertTrue(history.stage(copy))

                def check(header, body, proof):
                    self.assertEqual((header, body), (head.encode(), raw_body))
                    return verification.bind_policy1_dispute(
                        proof, head.id, table.pairs, head.item_count, table.root, jobs=jobs, table=table)

                with patch.object(jobs, "scorer", wraps=jobs.scorer) as score:
                    with self.assertRaisesRegex(Pending, "missing historical header pins"):
                        history.resolve(check)
                    self.assertEqual(history.resolve(check, pins=framing.PINS)[0], index)
                    for invalid in (index - 1, index + 1):
                        history.expect_evidence(response.inventory, query=replace(query, index=invalid))
                        with self.assertRaisesRegex(ValueError, "dispute index"):
                            history.resolve(check, pins=framing.PINS)
                    score.assert_not_called()

    def test_index_admission_with_pinned_reader(self):
        with (JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(), resources=self.pool) as jobs,
              self.retained(jobs=jobs) as retained):
            head, package, table, _, _ = retained
            span = package.ranges.body
            with span.retain_pin(), span.reserve_reader():
                used = tuple(self.pool._used)
                with patch.object(span.source, "read_at", wraps=span.source.read_at) as read:
                    for limit, error in ((None, "local memory capacity"),
                                         (replace(self.capacity, files=used[2]), "local files capacity")):
                        with patch.object(self.pool, "measure", return_value=limit):
                            with self.assertRaisesRegex(Pending, error):
                                with proofs.ComparisonProofs.open(head, table, self.pool):
                                    self.fail("unadmitted proof index")
                        self.assertEqual(tuple(self.pool._used), used)
                        read.assert_not_called()
                with proofs.ComparisonProofs.open(head, table, self.pool) as archive:
                    self.assertTrue(archive.get(0, single=True))
                self.assertEqual(tuple(self.pool._used), used)

    def test_policy_zero_reader_and_active_migration(self):
        old_draw = Draw(execution.SEED, execution.draw_vectors.CatalogAndDraw.fixture)
        old_pair = replace(self.fixture.pairs[0], draw=old_draw, number=0)
        with JobExecution.for_test(execution.SETTINGS, tokenizer=execution.tokenizer(), resources=self.pool) as jobs:
            draw = execution.Policy1Draw.for_migration(framing.NET, Z, framing.GENESIS,
                                                       execution.draw_vectors.CatalogAndDraw.base)
            pair = replace(self.fixture.pairs[0], draw=draw, number=0)
            items = tuple(pair.produce(jobs))
            raw, count, root = execution.encode_panel((pair,), (items,))
            head = framing.header(V7 + bytes(5), item_count=count, item_root=root)
            table = verification.Policy1ItemTable.read(Reader(raw), (pair,), count, root, jobs=jobs)
            with proofs.ComparisonProofs.open(head, table, self.pool) as archive:
                last = archive.get(1543)
                self.assertEqual(verification.comparison_membership(last, head, 1543, context=archive.context), items[-1:])
                self.assertEqual(items[-1].comparison, 0)
                with self.assertRaisesRegex(ValueError, "version"):
                    verification.comparison_membership(V1 + last[2:], head, 1543, context=archive.context)
        left, _, _ = execution.evaluate(old_draw, old_pair.before)
        right, _, _ = execution.evaluate(old_draw, old_pair.after)
        old_table = verification.ItemTable.build((old_pair,), ((left, right),))
        raw = Body().encode()
        old = framing.header(raw, item_count=1544, item_root=old_table.root, version=V6)
        with proofs.ComparisonProofs.open(old, old_table, self.pool) as archive:
            wire = archive.get(0)
            parsed = verification.comparison_membership(wire, old, 0, context=archive.context)
            self.assertEqual(parsed, tuple(old_table.items))
            self.assertEqual(verification.comparison_membership(wire, old, 0), parsed)
            self.assertEqual(archive.item(1543), old_table.dispute(old.id, 1543))
            for index in (-1, 1, 2):
                with self.assertRaisesRegex(ValueError, "legacy comparison offset|comparison selector"):
                    verification.comparison_membership(wire, old, index)
            with self.assertRaisesRegex(ValueError, "legacy comparison offset"):
                archive.get(0, single=True)
