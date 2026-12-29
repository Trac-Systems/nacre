"""Private producer, clean follower and exact work-input regressions."""
from dataclasses import replace
from os import environ
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import admission, capacity, consensus, grants, node_produce, replay, transactions
from reference.py.nacre_ref.consensus import Pending, V7
from reference.py.nacre_ref.edits import fixture
from reference.py.nacre_ref.ledger import Account
from reference.py.nacre_ref.nbe import H, MAX_U128, Reader, V2, Z, root, seq, u16
from reference.py.nacre_ref.exam import encode_row
from reference.py.nacre_ref.node_jobs import JobExecution
from reference.py.nacre_ref.node_rows import RowLayout
from reference.py.nacre_ref.node_stream import PART_BYTES, Reservations, Resources, Seekable, Span
from reference.py.nacre_ref.randomx import DEFAULT_LIBRARY
from reference.py.nacre_ref.scorer import Work, scorer_definition
from reference.py.nacre_ref.verification import ItemResult
from reference.py.tests.checkpoints import fake_work
from reference.py.tests.test_mined_replay import authority, restamp
from reference.py.tests import test_node_regular_funding as regular
from reference.py.tests import test_node_settlement as settlement


class ActiveProduction(TestCase):
    @classmethod
    def setUpClass(cls):
        # Reuse the public, signed active-profile proposal and landing history.
        with fake_work():
            fixture = settlement.selection.CheckedSelection
            fixture.setUpClass()
            cls.fixture = fixture()
            cls.net, cls.author, cls.producer = fixture.net, fixture.author, fixture.producer
            cls.boundary = fixture.boundary

    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.capacity = Resources(2**30, 2**30, 32)
        self.resources = Reservations(lambda: self.capacity, directory)

    def prepare(self, p, **options):
        options.setdefault("time_ms", p.times[-1] + 1)
        options.setdefault("resources", self.resources)
        return node_produce.prepare(self.net, p, self.producer, **options)

    def follow(self, p, template, *, audit=False, publish=False):
        header = node_produce.mine(template, p)
        resources = Reservations(lambda: self.capacity, self.resources.directory)
        follower = replay.BranchIndex(p, resources=resources)
        result = follower.stage(self.net, p, template.body, template.payloads, header=header.encode(), all_items=audit)
        self.assertEqual((result.work, result.charged), (template.work, template.charged))
        if publish:
            follower.select()
            self.assertEqual(follower.tip.id, result.child.id)
        return result

    def positive_landing(self):
        case = settlement.CheckedSettlement()
        case.fixture, case.net, case.author, case.producer = self.fixture, self.net, self.author, self.producer
        case.resources = Reservations(lambda: self.capacity, self.resources.directory)
        prepared = replay.checked_activation(self.net, self.boundary, {})
        case.active = self.fixture.stage_height(self.boundary, prepared)
        return case, case.landing_fixture()

    @staticmethod
    def openings(improvement):
        return tuple(edit.opening for edit in improvement.edits)

    @fake_work()
    def test_generated_landing_zero_and_backed_match_clean_follower(self):
        case, (p, claim, payloads, pair, expected, _, key, grant, commit, demand) = self.positive_landing()
        before = p.book.committed_root()
        fixed_proof = None
        for backed, tip in ((False, 19), (True, 14197), (True, 14198)):
            with self.subTest(backed=backed, tip=tip):
                _, tx = case.transfer(p, tip=tip)
                signer = dict(mining_key=key, grant_id=grant) if backed else {}
                calls = []
                original = JobExecution.score_endpoint

                def score(jobs, draw, position, scorer):
                    calls.append((position, scorer.model.id))
                    return original(jobs, draw, position, scorer)

                with patch.object(JobExecution, "score_endpoint", score):
                    template = self.prepare(p, openings=self.openings(claim), payloads=payloads,
                                            transactions=(tx,), **signer)
                self.assertEqual(calls, [(pos, model.id) for pos in range(len(expected))
                                         for model in (pair.before, pair.after)])
                with patch("reference.py.nacre_ref.node_samples.secrets.randbelow", return_value=0):
                    result = self.follow(p, template, publish=True)
                items = tuple(result.table.iter_pair(0))
                self.assertEqual(tuple(item.encode(draw=pair.draw) for item in items),
                                 tuple(item.encode(draw=pair.draw) for item in expected))
                self.assertEqual(result.table.root, root(pair.digest(item) for item in expected))
                self.assertEqual(result.child.header.item_count, 1624)
                self.assertEqual(result.checked, 52 if backed else 1624)
                parsed = result.table.source.data
                self.assertEqual(parsed.length, len(template.body) - parsed.start)
                spec = replay.selected_header(p, result.child.header.encode(), None, network=self.net)[0]
                ranges = replay._decode_isolated_body(p, template.body, spec, None, self.resources)
                self.assertEqual(ranges.improvement[:], b"\1" + claim.encode())
                package = template.body + b"".join(payloads.values())
                self.assertEqual((spec.gain, spec.last_target, spec.part_root, spec.package_bytes),
                                 (claim.edits[0].gain, demand,
                                  root(package[i:i + PART_BYTES] for i in range(0, len(package), PART_BYTES)),
                                  len(package)))
                self.assertEqual((result.gross, result.minted, result.payout["pay"]), (385802, 485802, [337577]))
                self.assertEqual(result.child.book.mining_grant(self.producer).locked, 1000000 if backed else 0)
                if fixed_proof is not None:
                    self.assertNotEqual(spec.score_auth, fixed_proof)
                    with self.assertRaises(ValueError):
                        grants.check_backing(grants.ScoreHeader.decode(spec.core, policy=1), fixed_proof, spec.bond,
                                             p.book.mining_backing(self.producer))
                fixed_proof = spec.score_auth
                self.assertEqual(p.book.committed_root(), before)
                self.assertEqual(result.child.model.id, pair.after.id)
                self.assertEqual(result.child.book.values[22, commit.id][:2], V2)

        producer = self.net.keys["producer"]
        details = dict(openings=self.openings(claim), payloads=payloads, mining_key=key, grant_id=grant)
        nonce = p.book.accounts[self.producer].lanes[0]
        close = transactions.Tx(p.net, transactions.Participant(self.producer, nonce=nonce),
                                (transactions.MiningClose(grant),), 400000, 0, p.height + 1, policy=1).signed(producer)
        _, excess_tip = case.transfer(p, tip=14199)
        with patch.object(JobExecution, "scorer", side_effect=AssertionError("premature scorer")):
            for tx in (excess_tip, close):
                with self.assertRaisesRegex(ValueError, "mining grant backing"):
                    self.prepare(p, transactions=(tx,), **details)
            wrong_key = dict(details, mining_key=producer)
            with self.assertRaisesRegex(ValueError, "mining grant backing"):
                self.prepare(p, **wrong_key)
        zero = self.prepare(p, openings=self.openings(claim), payloads=payloads, transactions=(close,))
        self.assertIsNone(zero.header.score_auth)
        self.assertIsNone(self.follow(p, zero).child.book.mining_grant(self.producer))
        self.assertEqual(p.book.committed_root(), before)

    def pair_landing(self):
        p = self.follow(self.boundary, self.prepare(self.boundary)).child
        p = replace(p, controller=replace(p.controller, capacity=capacity.Capacity(score=2)))
        # Fund independent authors and a mining-only key at the trusted checkpoint.
        book = p.book.copy()
        second = self.net.keys["author-b"]
        producer = self.net.keys["producer"]
        book.accounts[second.account] = Account(1_000_000, second.rule)
        book.accounts[producer.account] = Account(10_000_000, producer.rule)
        key = self.net.keys["author-a"]
        account, grant = grants.open_grant(producer.account, H("tx", b"p20 backing"), book.accounts[producer.account],
                                           key.public, 5_000_000, 1000)
        book.accounts[producer.account] = account
        book.save_mining_grant(producer.account, grant)
        p = regular.checked_state(p, book)
        due = replay.start_block(p, None)[3][p.height + 1]
        # Third commitment conflicts with the first edit and remains available to omit.
        candidates = []
        for author, channel in ((self.author, 0), (second, 1), (producer, 0)):
            edit = replace(fixture(channel), version=V2)
            declared = admission.Declaration.read(Reader(edit.declaration(p.height)), capacity.edit_limits(due.capacity))
            payload = edit.payload()
            hidden = admission.hide_payload(due.net, due.anchor, due.trial.a, due.trial.j, author.account, Z,
                                            H("edit-payload", payload), policy=1)
            fee = admission.registration_fee(due.trial, len(declared.uses), rules=due.admission)
            draft = restamp(admission.Commitment(due.net, due.anchor, due.trial.a, due.trial.j, due.rules, due.pool,
                                                author.account, author.account, hidden, None, None, declared, fee,
                                                0, b"", policy=1))
            commit = replace(draft, auth=authority(author, due.net, "commit-sign", draft.core, initial=False))
            candidates.append((commit, author, edit, 0, 0))
        registrations = tuple(sorted(commit.encode() for commit, *_ in candidates))
        result = self.follow(p, self.prepare(p, registrations=registrations))
        self.assertEqual(len(result.child.registrations), 3)
        p = result.child
        while p.height + 1 < due.trial.b:
            p = self.follow(p, self.prepare(p)).child
        return p, candidates, key, grant.id

    @fake_work()
    def test_two_columns_omission_rebuild_and_independent_serial_jobs(self):
        p, candidates, key, grant = self.pair_landing()
        improvement, payloads, terms = regular.prefix(p, candidates[:2])
        omitted, _, _ = regular.prefix(p, (candidates[2],))
        survivor_id = admission.Reveal.decode(improvement.edits[1].opening, terms.admission, policy=1).commit
        only, survivor_payloads, _ = regular.prefix(p, tuple(candidate for candidate in candidates[:2]
                                                            if candidate[0].id == survivor_id))
        omitted_openings = (*self.openings(improvement), *self.openings(omitted))
        commit_ids = {row.commit.id: admission.priority(row, improvement.seed) for row in p.registrations}
        omitted_openings = tuple(sorted(omitted_openings, key=lambda raw: commit_ids[
            admission.Reveal.decode(raw, terms.admission, policy=1).commit]))
        signer = dict(mining_key=key, grant_id=grant)
        parent_root = p.book.committed_root()
        with patch.object(JobExecution, "scorer", side_effect=AssertionError("premature scorer")):
            with self.assertRaisesRegex(ValueError, "accepted conflict|slot count"):
                self.prepare(p, openings=omitted_openings, payloads=payloads, **signer)
        calls = []
        original = JobExecution.score_endpoint

        def score(jobs, draw, position, scorer):
            calls.append((position, scorer.model.id))
            return original(jobs, draw, position, scorer)

        with patch.object(JobExecution, "score_endpoint", score):
            template = self.prepare(p, openings=self.openings(improvement), payloads=payloads, **signer)
        result = self.follow(p, template, audit=True)
        pairs = result.table.pairs
        self.assertEqual((len(pairs), result.checked, result.child.improvements), (2, 3088, 1))
        self.assertEqual(len(calls), 3 * 1544)
        self.assertEqual(len(set(calls)), 3 * 1544)
        self.assertEqual(result.child.book.committed_root(), self.follow(p, template).child.book.committed_root())
        scorer = scorer_definition(p.model.profile)
        leaves = []
        with JobExecution.for_test(p.book.settings, resources=self.resources) as jobs:
            for index, pair in enumerate(pairs):
                def serial_rows():
                    # Two independently constructed scorers for each comparison.
                    with jobs.scorer(pair.before, scorer) as left, jobs.scorer(pair.after, scorer) as right:
                        for position, (kind, ordinal, _) in enumerate(RowLayout(pair.draw).recipes()):
                            before, before_ids = jobs.score_endpoint(pair.draw, position, left)
                            after, after_ids = jobs.score_endpoint(pair.draw, position, right)
                            yield ItemResult(pair.number, position, kind, ordinal, before, after, before_ids, after_ids)

                endpoint = ([], [])
                for actual, expected in zip(result.table.iter_pair(index), serial_rows(), strict=True):
                    self.assertEqual(actual.encode(draw=pair.draw), expected.encode(draw=pair.draw))
                    prefix = u16(3) + pair.draw.id + pair.before.id + pair.after.id
                    leaves.append(H("exam-result", prefix + expected.encode(draw=pair.draw)))
                    for column, score in zip(endpoint, (expected.baseline, expected.child), strict=True):
                        column.append(encode_row(score))
                commitment = result.table.commitments[index]
                for model, column, digest in zip((pair.before, pair.after), endpoint,
                                                 (commitment.before_scores, commitment.after_scores), strict=True):
                    self.assertEqual(H("exam-scores", V2 + pair.draw.id + model.id + seq(column)), digest)
        self.assertEqual(template.header.item_root, root(leaves))
        models = [p.model, *(pair.after for pair in pairs)]
        lengths = [n for k, _, job in pairs[0].draw.jobs if 7 <= k < 17 for n in replay.grade(k, job, None)]
        self.assertEqual(template.work,
                         sum(sum(Work(model).panel(lengths).values()) for model in models) + 6 * (1 << 30))
        self.assertEqual(p.book.committed_root(), parent_root)

        reduced = self.prepare(p, openings=self.openings(only), payloads=payloads, **signer)
        clean = self.prepare(p, openings=self.openings(only), payloads=survivor_payloads, **signer)
        self.assertEqual((reduced.body, reduced.header.core, reduced.payloads),
                         (clean.body, clean.header.core, clean.payloads))
        self.assertNotEqual(reduced.header.core, template.header.core)
        survivor = self.follow(p, reduced, audit=True)
        self.assertEqual(survivor.table.pairs[0].before.id, p.model.id)
        self.assertNotEqual(survivor.table.pairs[0].before.id, result.table.pairs[1].before.id)
        self.assertEqual(survivor.child.model.id, only.edits[0].after)

    @fake_work()
    def test_dirty_spool_and_capacity_cancel_leave_identical_retry(self):
        _, (p, claim, payloads, *_) = self.positive_landing()
        args = dict(openings=self.openings(claim), payloads=payloads)
        before = p.book.committed_root()
        with patch.object(JobExecution, "scorer", side_effect=AssertionError("unadmitted scorer")):
            self.capacity = None
            with self.assertRaisesRegex(Pending, "local memory capacity"):
                self.prepare(p, **args)
            self.capacity = Resources(2**30, 2**30, 1)
            with self.resources.temporary(1) as file:
                file.write(b"x")
                pinned = Span(Seekable(file), 0, 1, self.resources.chunk_bytes, self.resources)
                with self.assertRaisesRegex(Pending, "local files capacity"):
                    self.prepare(p, **args)
                self.assertEqual(pinned[:], b"x")
        self.assertEqual(self.resources._used, [0, 0, 0])
        template = self.prepare(p, **args)
        debit = self.resources._used[:]
        writes = 0
        write = node_produce._write

        def dirty(file, data):
            nonlocal writes
            writes += 1
            # Change a valid last history ID, retaining framing and length.
            if writes == template.header.item_count + 1:
                data = data[:-4] + (int.from_bytes(data[-4:], "little") ^ 1).to_bytes(4, "little")
            return write(file, data)

        with patch.object(node_produce, "_write", new=dirty):
            with self.assertRaisesRegex(ValueError, "item root"):
                self.prepare(p, **args)
        self.assertEqual(self.resources._used, debit)
        writes = 0

        def count(file, data):
            nonlocal writes
            writes += 1
            return write(file, data)

        with patch.object(node_produce, "_write", new=count):
            with self.assertRaisesRegex(Pending, "production cancelled"):
                self.prepare(p, cancelled=lambda: writes >= 18, **args)
        self.assertEqual(writes, 18)
        self.assertEqual(self.resources._used, debit)
        retry = self.prepare(p, **args)
        self.assertEqual((retry.header, retry.body), (template.header, template.body))
        self.assertEqual(p.book.committed_root(), before)

    @fake_work()
    def test_stale_template_changed_work_key_and_nonce_limits(self):
        p = self.boundary
        template = self.prepare(p)
        h = node_produce.mine(template, p)
        self.assertIsNotNone(h)
        self.assertEqual(h.encode()[:-16], template.header.encode()[:-16])
        self.assertIsNone(node_produce.mine(template, p, start_nonce=MAX_U128, attempts=0))
        for nonce in (-1, MAX_U128 + 1):
            with self.assertRaisesRegex(ValueError, "nonce start"):
                node_produce.mine(template, p, start_nonce=nonce)
        for attempts in (-1, 2):
            with self.assertRaisesRegex(ValueError, "nonce attempts"):
                node_produce.mine(template, p, start_nonce=MAX_U128, attempts=attempts)
        with patch.object(consensus, "work_hash", return_value=Z) as engine:
            for nonce in (0, 1, MAX_U128 - 1, MAX_U128):
                self.assertEqual(node_produce.mine(template, p, start_nonce=nonce, attempts=1).nonce, nonce)
                self.assertEqual(engine.call_args.args[1][-16:], nonce.to_bytes(16, "little"))

        side = self.follow(p, self.prepare(p, time_ms=p.times[-1] + 2)).child
        changed_ids = list(p.ids)
        changed_ids[consensus.work_key_height(h.height)] = H("block-header", b"new work epoch")
        stale_key = replace(p, ids=tuple(changed_ids))
        with patch.object(consensus, "work_hash", side_effect=AssertionError("stale hash input")):
            with self.assertRaisesRegex(Pending, "stale production parent"):
                node_produce.mine(template, side)
            with self.assertRaisesRegex(Pending, "stale production work key"):
                node_produce.mine(template, stale_key)
            with self.assertRaisesRegex(Pending, "stale production parent"):
                node_produce.mine(template, p, current_parent=lambda: side)
        self.assertEqual(self.follow(side, self.prepare(side)).child.header.parent, side.id)

    @fake_work()
    def test_preflight_time_and_transaction_count(self):
        p = self.boundary
        puzzle = consensus.puzzle_values(p.book.settings)
        prior = consensus.median(p.times, p.height, puzzle["Median"])
        last = prior + puzzle["BlockDrift"]
        for time in (prior - 1, prior, last + 1):
            with self.assertRaisesRegex(ValueError, "block time"):
                self.prepare(p, time_ms=time)
        for time in (prior + 1, last - 1, last):
            self.assertEqual(self.follow(p, self.prepare(p, time_ms=time)).child.header.time_ms, time)
        limit = p.book.parameter(6, "BlockTx")
        for count in (limit - 1, limit, limit + 1):
            with self.subTest(count=count):
                # Empty frames distinguish entry into Tx decoding from the outer bound.
                with self.assertRaisesRegex(ValueError, "transaction count" if count > limit else "truncated|length"):
                    self.prepare(p, transactions=(b"",) * count)

    def test_native_nonce_and_active_followers(self):
        if "NACRE_RANDOMX_LIB" not in environ and not DEFAULT_LIBRARY.is_file():
            self.skipTest("pinned native work library unavailable")
        active = self.follow(self.boundary, self.prepare(self.boundary)).child
        template = self.prepare(active)
        result = self.follow(active, template, publish=True)
        self.assertEqual((result.child.column.version, result.checked, result.block_pay), (7, 0, 100000))
        self.assertEqual(template.body, V7 + bytes(5))
        with fake_work():
            _, (p, claim, payloads, _, _, _, key, grant, _, _) = self.positive_landing()
        for backed in (False, True):
            signer = dict(mining_key=key, grant_id=grant) if backed else {}
            scored = self.prepare(p, openings=self.openings(claim), payloads=payloads, **signer)
            result = self.follow(p, scored, publish=True)
            self.assertEqual(result.checked, 52 if backed else 1624)

    @fake_work()
    def test_scored_migration_uses_predecessor_and_measured_outcome(self):
        case = settlement.CheckedSettlement()
        case.fixture, case.net, case.author, case.producer = self.fixture, self.net, self.author, self.producer
        case.resources = self.resources
        for passes in (False, True):
            with self.subTest(passes=passes):
                p, row, candidate = case.migration_parent(passes)
                before = p.book.committed_root()
                _, tx = case.transfer(p, tip=31)
                with patch.object(JobExecution, "generated_job", side_effect=AssertionError("generated migration job")):
                    template = self.prepare(p, transactions=(tx,))
                    result = self.follow(p, template, publish=True)
                self.assertEqual((result.checked, result.gross, result.block_pay), (1544, 0, 100000))
                self.assertEqual(result.child.model.id, candidate.id if passes else p.model.id)
                self.assertEqual(result.child.book.upgrade_receipts[row.id][-1], int(not passes))
                self.assertEqual(p.book.committed_root(), before)
