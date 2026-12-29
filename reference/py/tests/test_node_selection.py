"""Checked-parent selection and frozen trial definitions."""
from dataclasses import fields, replace
from pathlib import Path
import sys
from threading import Event, Thread
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import capacity, outcome, parameters, staging, transactions, trials, upgrade
from reference.py.nacre_ref.catalog import Policy1Catalog, View
from reference.py.nacre_ref.consensus import (PROFILE_TEST_NET, Accepted, Body, Header, Improvement, Pending, Rejection,
                                              TestBlockPins, TestHeader, Transition, difficulty, puzzle_values)
from reference.py.nacre_ref.exam import Policy1Draw
from reference.py.nacre_ref.ledger import Account
from reference.py.nacre_ref.model import MAX_U64, PINS
from reference.py.nacre_ref.nbe import H, Reader, V1, V2, Z, option, root, seq, u8, u16, u32, u64
from reference.py.nacre_ref.network import BlockColumn, Network, state
from reference.py.nacre_ref.replay import (Activation, BranchIndex, UnsupportedSuccessor, check_landing_draw,
                                           checked_activation, context, header_envelope, landing, preflight_activation,
                                           replay, selected_header, start_block, trial_context)
from reference.py.tests.checkpoints import fake_work
from reference.py.tests import test_node_isolated_profile as p1
from reference.py.tests import test_exam as exam_tests
from reference.py.tests.test_upgrades import checkpoint_at


class CheckedSelection(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.roster = p1.registry(0, 3)
        cls.next_roster = outcome.Registry((*p1.registry(3).families, outcome.Family(32, enabled=True)))
        cls.net = Network._for_profile_tests(((cls.roster, p1.REPORT, p1.SPEC),
                                             (cls.next_roster, p1.REPORT2, p1.SPEC2)),
                                             family_definitions=((32, 1, 0),))
        cls.author = cls.net.keys["author-a"]
        cls.producer = cls.net.keys["producer"].account
        tokenizer = Path(sys.prefix).parent / ".local" / "inputs" / "tokenizer"
        cls.tokenizer = {(35, bytes.fromhex(digest)): (tokenizer / name).read_bytes()
                         for (_, digest), name in zip(PINS, ("tokenizer.json", "tokenizer_config.json",
                                                             "chat_template.jinja"), strict=True)}
        p = cls.net.parent
        book = p.book.copy()
        book.accounts[cls.author.account] = Account(50_000_000_000, cls.author.rule)
        cls.funded = replace(p, book=book, state=state(None, cls.net.upgrade, p.minimum, book, book.total))
        action, detached, _ = p1.proposal(cls.net, parent=cls.funded, roster=cls.roster)
        cls.inputs = cls.tokenizer | detached
        cls.boundary, cls.row = cls.lock(cls.funded, action, cls.inputs)

    @classmethod
    def post(cls, parent, action, objects, *, network=None):
        key = cls.author
        nonce = parent.book.accounts[key.account].lanes[0]
        tx = transactions.Tx(parent.net, transactions.Participant(key.account, nonce=nonce), (action,),
                              400000, 0, parent.height + 1, policy=parent.column.policy)
        postings = upgrade.Postings(network or cls.net, objects, parent.rules, parent.book)
        book, result = transactions.settle(parent.book, (tx.signed(key),), parent.net, parent.height + 1,
                                           parent=parent, postings=postings)
        assert [bill["status"] for bill in result["bills"]] == [0]
        return book

    @classmethod
    def lock(cls, parent, action, objects, *, network=None):
        book = cls.post(parent, action, objects, network=network)
        row, = book.proposals.values()
        upgrade.start(book, row.start)
        upgrade.finish(book, row.start + upgrade.WINDOW - 1, [(2, 100)], 1 << row.bit)
        row, = book.proposals.values()
        upgrade.due(book, row.lock)
        p = checkpoint_at(parent, row.activation - 16, book)
        for height in range(row.activation - 15, row.activation):
            p = replace(checkpoint_at(p, height, book), previous=p)
        p = replace(p, state=state(None, H("upgrade-state", upgrade.proposal_state(book, p.rules)),
                                    p.minimum, book, book.total))
        return p, row

    def activation(self, p, row):
        t = Transition(row.id, row.artifact, 1, p.rules, p.model.id, p.minimum)
        return preflight_activation(p, t, p.book.staged[row.id])

    def header(self, parent, column, data, net=None):
        empty = root(())
        return Header(net or parent.net, parent.ids[0], parent.height + 1, parent.id, parent.times[-1] + 1,
                      difficulty(parent.times, parent.work[-1], puzzle_values(parent.book.settings)), self.producer,
                      *column.commitments, parent.model.id, H("state", parent.state), 0, empty, empty, empty, 0, empty, 0,
                      parent.target, parent.improvements, H("block-body", data), 0, len(data), root((data,)))

    def stage_height(self, p, activation=None):
        """Record checked preflight and opening state in a trusted history fixture."""
        book, trial, _, opened = start_block(p, activation)
        h = p.height + 1
        rules = activation.transition.rules if activation else p.rules
        wire = state(None, H("upgrade-state", upgrade.proposal_state(book, rules)), p.minimum, book, book.total)
        return replace(p, ids=p.ids+(H("block-header", p.id + u64(h)),), times=p.times+(p.times[-1]+1,),
                       work=p.work+(8,), book=book, rules=rules, state=wire, previous=p,
                       outcome_difficulty=p.outcome_successor(book.exams.base, h),
                       opened_trial=opened.get(h), admission=opened[h].snapshot if trial else None,
                       last_transition=h if activation else p.last_transition, reset=h if activation else p.reset,
                       controller=replace(p.controller, height=h))

    def test_isolated_bridge_columns_and_unapproved_codec_stop(self):
        p, row = self.boundary, self.row
        selected = self.activation(p, row)
        self.assertEqual((selected.transition.outcome, p.column.version, selected.column(p).version), (0, 6, 7))
        self.assertEqual(selected.column(p).commitments, (row.successor, selected.checked.parameters,
                                                        selected.catalog.id, p.column.suites))
        data = u16(7) + b"\x00\x00\x01" + H("transition", selected.transition.encode()) + b"\x00\x00"
        raw = u16(7) + self.header(p, selected.column(p), data).encode()[2:]
        index = BranchIndex(p)
        before = p.book.committed_root()
        self.assertFalse(index.upgrade_status()["missing_rules"])
        self.assertFalse(index.upgrade_status()["pending_settlement"])
        with patch.object(self.net, "_test_profile", None), \
             patch.object(Header, "decode", side_effect=AssertionError("semantic header decode")), \
             patch.object(Body, "decode", side_effect=AssertionError("semantic body decode")):
            for attempt in (raw, u16(6) + raw[2:], raw):
                with self.assertRaises(UnsupportedSuccessor) as blocked:
                    index.stage(self.net, p, data, header=attempt)
                self.assertEqual(blocked.exception.parameters, (parameters.BLOCK_VERSION,))
        self.assertEqual((p.book.committed_root(), index.tip, index.results), (before, p, {}))

        split = upgrade.rejection_digest(p, row.id)
        rejected = replace(p, splits=(Rejection(row.activation, p.id, row.id, split),))
        reject = checked_activation(self.net, rejected, {})
        self.assertEqual((reject.transition.outcome, reject.column(rejected)), (3, p.column))
        self.assertEqual(reject.domain(rejected), p.net[:4] + split[:4])
        self.assertNotEqual(reject.domain(rejected), p.net)
        self.assertEqual(self.activation(p, row), selected)

    def test_installed_private_pins_and_registration_grammar(self):
        from reference.py.nacre_ref import admission
        from reference.py.nacre_ref.model import HEAD, Region
        from reference.py.nacre_ref.replay import enroll_registrations
        from reference.py.tests.test_admission import declaration, frame, record

        p = self.stage_height(self.boundary, self.activation(self.boundary, self.row))
        book, trial, _, terms = start_block(p, None)
        ctx = terms[trial.a]
        self.assertEqual((ctx.policy, ctx.net, p.net_at(0)), (1, PROFILE_TEST_NET, PROFILE_TEST_NET))
        pins = TestBlockPins(p.net, p.ids[0], *p.column.commitments, 65536, 8192)
        self.assertEqual((pins.genesis, pins.pool, pins.net), (self.net.id, book.exams.base.id, ctx.net))
        for network_id in (1, 2, 3):
            with self.assertRaisesRegex(ValueError, "isolated test network"):
                replace(pins, net=u32(network_id) + u32(0))
        target = Region(p.model.profile.ordinals[HEAD], ((0, 1), (0, 1)))
        declared = declaration(p.height, (target,))
        for policy in (0, 1):
            commit = replace(record(ctx, self.author.account, Z, declared), policy=policy)
            bits = ctx.admission.stamp_bits
            for stamp in range(1 << 16):
                commit = replace(commit, stamp=stamp)
                if int.from_bytes(H("commit-stamp", commit.core), "big") >> (256 - bits) == 0:
                    break
            else:
                self.fail("no fixture registration stamp")
            proof = self.author.authority(ctx.net, "commit-sign", commit.core, initial=False)
            signed = replace(commit, auth=Reader(proof).blob(32768))
            if policy:
                parsed = frame(trial.a, (signed,), terms, ctx.admission)
                body = Body((signed.encode(),), parsed_registrations=parsed)
                result = enroll_registrations(p, book, body, terms)
                self.assertEqual(tuple(entry.commit for entry in result.registered), (signed,), result.skipped)
                with self.assertRaisesRegex(ValueError, "registration policy"):
                    admission._check_terms(replace(signed, policy=0), ctx)
            else:
                with self.assertRaisesRegex(ValueError, "version"):
                    frame(trial.a, (signed,), terms, ctx.admission)

    def test_catalog_cache_context_preserves_verdicts_and_visits(self):
        p = self.stage_height(self.boundary, self.activation(self.boundary, self.row))
        rules, detached, _ = p1.proposal(self.net, parent=p, roster=self.next_roster,
                                         report=p1.REPORT2, spec=p1.SPEC2)
        data, detached_data, _ = p1.proposal(self.net, parent=p, roster=self.next_roster, kind=1,
                                             bridge=False, spec=p1.SPEC2)
        objects = self.tokenizer | detached | detached_data

        def validate(order):
            posting = upgrade.Postings(self.net, objects, p.rules, p.book)
            visits = {}
            for action in order:
                before = dict(posting.stage.attempted), tuple(posting.stage.totals)
                posting.prepare(p.book, action.proposal, p.rules)
                self.assertEqual((posting.stage.attempted, tuple(posting.stage.totals)), before)
                with patch.object(posting.stage, "charge", wraps=posting.stage.charge) as charge:
                    if action is rules:
                        checked = staging.validate(posting, p.book, p, action.proposal, p.rules)
                        self.assertEqual(checked.catalog.registry, self.next_roster)
                        self.assertEqual(checked.visits, tuple(call.args for call in charge.call_args_list))
                    else:
                        with self.assertRaisesRegex(ValueError, "Pool extension length or empty registry"):
                            staging.validate(posting, p.book, p, action.proposal, p.rules)
                    visits[action] = tuple(call.args for call in charge.call_args_list)
            return visits, posting.stage.attempted, posting.stage.totals

        forward = validate((rules, data))
        self.assertEqual(validate((data, rules)), forward)
        self.assertEqual(validate((rules,))[0][rules], forward[0][rules])
        self.assertEqual(validate((data,))[0][data], forward[0][data])

    def test_legacy_activation_bounds_and_late_drift(self):
        settings = dict(self.funded.book.settings)
        for key, value in (((7, "BaseMax"), 1), ((6, "TargetMax"), 17180)):
            settings[key] = (value, *settings[key][1:])
        params = V1 + seq(parameters.encoded_rows(settings))
        action, inputs, _ = p1.proposal(self.net, parent=self.funded, params=params, bridge=False)
        p, row = self.lock(self.funded, action, self.tokenizer | inputs)
        for rate in (0, 1, 2):
            for target in (4294, 4295, 4296, 17179, 17180, 17181):
                with self.subTest(rate=rate, target=target):
                    changed = replace(p, state=p.state[:83] + rate.to_bytes(16, "little") + p.state[99:],
                                      target=target)
                    selected = checked_activation(self.net, changed, {})
                    passes = rate == 1 and 4295 <= target <= 17180
                    self.assertEqual(selected.transition.outcome, int(not passes))
                    self.assertEqual(selected.column(changed).rules, row.successor if passes else p.rules)
                    self.assertEqual((selected.positions, selected.raw, selected.comparisons(changed, p.net)),
                                     (0, 0, []))
        bound = MAX_U64 - settings[6, "TrialBlocks"][0] - settings[7, "Maturity"][0]
        check = p.book.staged[row.id]
        for height in (bound - 1, bound, bound + 1):
            if height <= bound:
                self.assertEqual(check.preflight(p, p.book, height), (0, 0))
            else:
                with self.assertRaisesRegex(ValueError, "successor deadline"):
                    check.preflight(p, p.book, height)
        selected = checked_activation(self.net, p, {})
        data = Body(transition=H("transition", selected.transition.encode())).encode()
        raw = self.header(p, selected.column(p), data).encode()
        for size in (590, 591, 592):
            envelope = raw.ljust(size, b"\0")[:size]
            if size < 591:
                with self.assertRaisesRegex(ValueError, "truncated"):
                    header_envelope(p, envelope)
            else:
                header_envelope(p, envelope)
        limit = p.book.parameter(6, "HeaderBytes")
        for size in (limit - 1, limit, limit + 1):
            envelope = raw.ljust(size, b"\0")
            if size <= limit:
                header_envelope(p, envelope)
            else:
                with self.assertRaisesRegex(ValueError, "header length"):
                    header_envelope(p, envelope)
        with patch("reference.py.nacre_ref.consensus.work_hash", side_effect=AssertionError("work before selection")):
            for version in (5, 6, 7):
                candidate = u16(version) + raw[2:]
                if version == 6:
                    self.assertEqual(selected_header(p, candidate, selected)[1], selected.column(p))
                else:
                    with self.assertRaisesRegex(ValueError, "version"):
                        replay(self.net, p, data, header=candidate)
            for version in (5, 7):
                changed = u16(version) + data[2:]
                rebound = self.header(p, selected.column(p), changed).encode()
                with self.assertRaisesRegex(ValueError, "version"):
                    replay(self.net, p, changed, header=rebound)
        self.assertEqual(checked_activation(self.net, p, {}), selected)

    def test_missing_and_unknown_staging_preserve_reader_and_clean_retry(self):
        p, row = self.boundary, self.row
        book = p.book.copy()
        book.staged.clear()
        p = replace(p, book=book)
        report = (43, H("upgrade-spec", p1.REPORT))
        inputs = self.inputs.copy()
        del inputs[report]
        for unavailable in (inputs, inputs | {report: b"copy with a wrong digest"}):
            with self.assertRaisesRegex(Pending, "unavailable kind 43"):
                checked_activation(self.net, p, unavailable)

        ready, released = Event(), Event()
        seen = []

        def read():
            pinned = p.column
            ready.set()
            if released.wait(20):
                seen.append(pinned)

        class Inputs(dict):
            unknown = True

            def get(self, key):
                if key == report and self.unknown:
                    raise staging.StagingCapacity("local capacity unknown")
                return super().get(key)

        source = Inputs(self.inputs)
        reader = Thread(target=read)
        reader.start()
        prior = p.book.committed_root()
        try:
            self.assertTrue(ready.wait(10))
            with self.assertRaisesRegex(staging.StagingCapacity, "capacity unknown"):
                checked_activation(self.net, p, source)
            source.unknown = False
            expected = self.activation(self.boundary, row)
            selected = [checked_activation(self.net, p, attempt) for attempt in (source, self.inputs)]
            for chosen in selected:
                self.assertEqual((chosen.transition.proposal, chosen.transition.outcome, chosen.column(p).version),
                                 (row.id, 0, 7))
                self.assertEqual(chosen.column(p).commitments, expected.column(p).commitments)
            retried, clean = selected
            self.assertEqual(retried.transition, clean.transition)
            self.assertEqual(retried.column(p), clean.column(p))
            self.assertEqual(retried.stage, clean.stage)
            self.assertEqual(p.book.committed_root(), prior)
            self.assertFalse(p.book.staged)
        finally:
            released.set()
            reader.join()
        self.assertEqual(seen, [p.column])

    def test_frozen_trials_and_active_draw_release(self):
        p = self.stage_height(self.boundary, self.activation(self.boundary, self.row))
        self.assertIsNone(p.opened_trial)
        self.assertIsNone(landing(p))
        first = self.stage_height(p)
        terms = first.opened_trial
        self.assertEqual((terms.trial.j, terms.column, terms.plan), (0, p.column, outcome.Plan.initial(self.roster)))
        levels = (3,) + (0,) * 31
        updated = outcome.Plan(2, levels)
        book = first.book.copy()
        openings = []
        for letter in "AB":
            post = replace(exam_tests.SealedPosts.post(self, letter), base=book.exams.base.id)
            action = exam_tests.SealedPosts.seal(self, post)
            tid = H("tx", action.encode())
            book.exams.seal(tid, book.exams.reserve(tid, self.author.account, first.height, action))
            openings.append(transactions.ExamOpen(tid, Z, post))
        first = replace(first, book=book, outcome_difficulty=outcome.Difficulty(updated, p.height, first.height))
        second = self.stage_height(first)
        new = second.opened_trial
        self.assertIs(trial_context(second, terms.trial.a), terms)
        self.assertEqual(new.plan, updated)
        self.assertEqual(new.registry.weight(0), terms.registry.weight(0))
        self.assertEqual(terms.plan.scale, 0)
        with self.assertRaisesRegex(TypeError, "assignment"):
            terms.snapshot.accounts[Z] = None

        q = second
        c, s = new.trial.c, new.trial.s
        accepted = []
        while q.height + 1 < new.trial.b:
            q = self.stage_height(q)
            if q.height == c + 1:
                book = q.book.copy()
                for action in reversed(openings):
                    for height in sorted({c, c + 1, c + 2, s - 1, s, s + 1}):
                        if c < height < s:
                            book.exams.preflight(action, self.author.account, height, q.opened_trial.trial)
                        else:
                            with self.assertRaisesRegex(ValueError, "opening window"):
                                book.exams.preflight(action, self.author.account, height, q.opened_trial.trial)
                    tid = H("tx", action.encode())
                    book.exams.complete(tid, action, True)
                    accepted.append(tid)
                q = replace(q, book=book)
        self.assertIs(landing(q), new)
        with self.assertRaisesRegex(ValueError, "improvement height"):
            context(q, terms.trial)
        view, draw, (_, ends, seed_input) = context(q, new.trial)
        from reference.py.nacre_ref.node_rows import RowLayout
        from reference.py.tests.test_node_job_execution import JobExecution, admitted, tokenizer

        self.assertIsInstance(q.book.exams.base, Policy1Catalog)
        self.assertIsInstance(draw, Policy1Draw)
        direct = Policy1Draw.from_view(draw.seed, view, outcome.FrozenPlan(self.roster, updated))
        self.assertEqual((draw.id, draw.jobs, draw.ordinals, draw.schedule),
                         (direct.id, direct.jobs, direct.ordinals, direct.schedule))
        self.assertEqual(RowLayout(draw).width, 8)
        with JobExecution.for_test(q.book.settings, tokenizer=tokenizer(), reserve=admitted) as jobs:
            position = draw.schedule.bands[0].first
            self.assertEqual(jobs.generated_job(draw, position).key, draw.generated_job(position))
        self.assertEqual(q.book.exams.view(terms.trial).posts, ())
        self.assertEqual(view.posts, tuple(accepted))
        self.assertEqual(view.id, H("exam-view", V1 + new.pool + seq(accepted)))
        trial = new.trial
        claim = trials.DrawTerms(new.anchor, trial.a, trial.j, trial.s, q.ids[trial.s], H("seed", seed_input),
                                 view.id, draw.id)
        self.assertEqual(check_landing_draw(q, new, claim, ends), draw)
        other_draw = new.draw(claim.seed, View(q.book.exams.base))
        self.assertNotEqual(other_draw.id, claim.draw)
        self.assertEqual(other_draw.generated_job(outcome.BASE_ROWS), draw.generated_job(outcome.BASE_ROWS))
        for delta in (-1, 0, 1):
            changed = replace(claim, draw_height=trial.s + delta)
            if delta == 0:
                self.assertEqual(check_landing_draw(q, new, changed, ends), draw)
            else:
                with self.assertRaisesRegex(ValueError, "trial draw ancestry"):
                    check_landing_draw(q, new, changed, ends)
        for changed, expected in ((replace(claim, view=Z), "seed or view"),
                                  (replace(claim, draw=Z), "changed draw")):
            with self.assertRaisesRegex(ValueError, expected):
                check_landing_draw(q, new, changed, ends)
        for count in (len(ends) - 1, len(ends) + 1):
            with self.assertRaisesRegex(ValueError, "delay proof"):
                check_landing_draw(q, new, claim, (ends + (Z,))[:count])
        with self.assertRaisesRegex(ValueError, "trial Net"):
            check_landing_draw(q, replace(new, net=new.net[:4] + b"test"), claim, ends)
        with self.assertRaisesRegex(ValueError, "delay end"):
            check_landing_draw(q, new, claim, (*ends[:-1], Z))
        for burial in (q.height - 1, q.height, q.height + 1):
            # Vary only the required parent height so the sole landing still matches.
            frozen = replace(new, trial=replace(trial, f=burial + 1))
            if burial <= q.height:
                self.assertEqual(check_landing_draw(q, frozen, claim, ends), draw)
            else:
                with self.assertRaisesRegex(ValueError, "draw burial"):
                    check_landing_draw(q, frozen, claim, ends)
        schedule = new.plan.schedule(new.registry)
        for band in schedule.bands:
            for position in (band.first - 1, band.first, band.first + 1,
                             band.first + band.quota - 1, band.first + band.quota, band.first + band.quota + 1):
                if outcome.BASE_ROWS <= position < schedule.rows:
                    expected = next(b for b in schedule.bands if b.first <= position < b.first + b.quota)
                    self.assertEqual(schedule.job(claim.seed, position), outcome.GenerationKey(
                        expected.family.generator, claim.seed, expected.family.id, expected.level,
                        position - expected.first))
                else:
                    with self.assertRaisesRegex(ValueError, "generated position"):
                        schedule.job(claim.seed, position)

    def test_membership_preserves_plan_and_registry_change_restarts_scale(self):
        p = self.stage_height(self.boundary, self.activation(self.boundary, self.row))
        plan = outcome.Plan(2, (1, 0, 0, 2) + (0,) * 28)
        old = outcome.Difficulty(plan, p.height, p.height)
        p = replace(p, outcome_difficulty=old,
                    controller=replace(p.controller, capacity=capacity.Capacity(score=5)))
        base = p.book.exams.base
        entries = base.entries[0]
        shard = V2 + u8(0) + seq(entry.family + entry.problem for entry in entries[:-1])
        shard_id = H("exam-shard", shard)
        pool = p.book.active_data[30, base.id]
        reduced = pool[:7] + u32(len(entries)-1) + seq((shard_id,)) + pool[44:]
        action, objects, _ = p1.proposal(self.net, parent=p, kind=1, bridge=False, pool=reduced)
        objects[28, shard_id] = shard
        posting = upgrade.Postings(self.net, objects, p.rules, p.book)
        posting.prepare(p.book, action.proposal, p.rules)
        membership = staging.validate(posting, p.book, p, action.proposal, p.rules)
        self.assertEqual(membership.preflight(p, p.book, p.height + 1), (0, 0))
        self.assertIs(p.outcome_successor(membership.catalog, p.height + 1), old)
        self.assertNotEqual(membership.catalog.id, base.id)

        action, objects, _ = p1.proposal(self.net, parent=p, roster=self.next_roster,
                                         report=p1.REPORT2, spec=p1.SPEC2)
        posting = upgrade.Postings(self.net, objects, p.rules, p.book)
        posting.prepare(p.book, action.proposal, p.rules)
        changed = staging.validate(posting, p.book, p, action.proposal, p.rules)
        self.assertEqual(changed.preflight(p, p.book, p.height + 1), (0, 0))
        state = p.outcome_successor(changed.catalog, p.height + 1)
        self.assertEqual(state.plan, outcome.Plan(0, plan.levels + (0,)))
        self.assertEqual(state.comparable_since, p.height + 1)
        self.assertEqual(p.outcome_difficulty, old)

        t = Transition(self.row.id, Z, 1, p.rules, p.model.id, p.minimum)
        attempt = Activation(t)
        for net in (p.net, p.net[:4] + b"test"):
            draw = attempt.migration_draw(p, net)
            self.assertEqual(draw.seed, H("migration-draw", V1 + net + t.proposal + p.id))
            self.assertEqual(draw.pool, base.id)
            self.assertEqual(draw.schedule, outcome.Plan.initial(base.registry).schedule(base.registry))
            self.assertEqual(draw, Policy1Draw.for_migration(net, t.proposal, p.id, base))
        with self.assertRaisesRegex(ValueError, "inactive trial start"):
            trial_context(p, p.last_transition)

    def test_regular_uses_frozen_opening_policy(self):
        from reference.py.nacre_ref import admission
        from reference.py.nacre_ref import replay as replay_module
        from reference.py.tests.test_node_signing import SigningHistory

        p = self.stage_height(self.boundary, self.activation(self.boundary, self.row))
        p = self.stage_height(p)
        terms = p.opened_trial
        while p.height + 1 < terms.trial.b:
            p = self.stage_height(p)
        view, draw, (_, ends, seed_input) = context(p, terms.trial)
        SigningHistory.setUpClass()
        signing = SigningHistory()
        record = signing.commit(signing.start(1))
        opening = signing.reveal(record, draw=draw.id).encode()
        trial = terms.trial
        improvement = Improvement(terms.anchor, trial.a, trial.j, trial.s, p.ids[trial.s], H("seed", seed_input),
                                  view.id, draw.id, ends, root(()), (Accepted(opening, 0, 0, 0, Z),))
        with (patch.object(BlockColumn, "policy", 0),
              patch.object(admission, "select", return_value=()) as select):
            replay_module.regular(p, p.book, improvement, {}, terms)
            self.assertEqual(tuple(select.call_args.args[1]), (record.id,))

    def test_replay_hands_installed_policy_to_settlement(self):
        from reference.py.nacre_ref import replay as replay_module

        class AtSettlement(Exception):
            pass

        # Exercise the settlement boundary without enabling the unfinished v7 path.
        with patch.object(BlockColumn, "policy", 1), patch.object(
                replay_module.transactions, "settle", side_effect=AtSettlement) as settle:
            with self.assertRaises(AtSettlement):
                replay(self.net, self.net.parent, Body().encode(), producer=self.producer)
        self.assertEqual(settle.call_args.kwargs["policy"], 1)

    def test_family_support_at_lock_and_activation(self):
        from reference.py.nacre_ref import families
        from reference.py.nacre_ref.families.test_integration import _answer
        from reference.py.nacre_ref.model import Model
        from reference.py.nacre_ref.node_jobs import JobExecution
        from reference.py.nacre_ref.scorer import F, SCORER
        from reference.py.tests.test_node_job_execution import admitted, tokenizer

        p = self.stage_height(self.boundary, self.activation(self.boundary, self.row))
        action, detached, _ = p1.proposal(self.net, parent=p, roster=self.next_roster,
                                          report=p1.REPORT2, spec=p1.SPEC2)
        objects = self.tokenizer | detached
        book = self.post(p, action, objects)
        row, = book.proposals.values()
        upgrade.start(book, row.start)
        other = book.copy()
        upgrade.finish(book, row.start + upgrade.WINDOW - 1, [(2, 100)], 1 << row.bit)
        self.assertEqual((book.proposals[row.bit].status, book.proposals[row.bit].lock), (2, row.start + upgrade.WINDOW))

        # A node reopening the lock may have different local family support.
        with patch.object(families, "GENERATOR_1", dict(families.GENERATOR_1) | {32: families.GENERATOR_1[0]}):
            upgrade.finish(other, row.start + upgrade.WINDOW - 1, [(2, 100)], 1 << row.bit)
            boundary, row = self.lock(p, action, objects)
            through = boundary.height - (boundary.height - outcome.FINALITY) % outcome.WINDOW
            boundary = replace(boundary, outcome_difficulty=replace(boundary.outcome_difficulty, last_update=through))
            with self.assertRaisesRegex(Pending, "unsupported outcome family 32"):
                checked_activation(self.net, boundary, {})
        self.assertEqual(book.committed_root(), other.committed_root())
        self.assertEqual(book.proposals, other.proposals)
        checked = boundary.book.staged[row.id]
        status = BranchIndex.resume(boundary).upgrade_status()
        self.assertEqual(status["missing_families"], (self.next_roster.families[-1],))
        self.assertTrue(status["missing_rules"])
        self.assertFalse(status["pending_settlement"] or status["missing_staging"])
        split = upgrade.rejection_digest(boundary, row.id)
        rejected = replace(boundary, splits=(Rejection(row.activation, boundary.id, row.id, split),))
        self.assertFalse(BranchIndex(rejected).upgrade_status()["missing_rules"])
        self.assertEqual(checked_activation(self.net, rejected, {}).transition.outcome, 3)
        with self.assertRaisesRegex(Pending, "unsupported outcome family 32"):
            checked_activation(self.net, boundary, {})
        transition = Transition(row.id, None, 0, row.successor, boundary.model.id, boundary.minimum)
        selected = Activation(transition, catalog=checked.catalog, checked=checked)
        with self.assertRaisesRegex(Pending, "unsupported outcome family 32"):
            start_block(boundary, selected)
        self.assertIs(boundary.book.staged[row.id], checked)
        for generator, class_ in ((2, 0), (1, 1)):
            rows = list(self.roster.families)
            rows[0] = replace(rows[0], generator=generator, class_=class_)
            changed = replace(checked.catalog, registry=outcome.Registry(rows))
            with self.assertRaisesRegex(Pending, f"family 0 generator {generator} class {class_}"):
                replace(checked, catalog=changed).require_supported_families()

        supported = p1.registry(3, 10)
        network = Network._for_profile_tests(((self.roster, p1.REPORT, p1.SPEC),
                                              (supported, p1.REPORT2, p1.SPEC2)))
        book = network.parent.book.copy()
        book.accounts[self.author.account] = self.funded.book.accounts[self.author.account]
        funded = replace(network.parent, book=book)
        first, extra, _ = p1.proposal(network, parent=funded, roster=self.roster)
        boundary, row = self.lock(funded, first, self.tokenizer | extra, network=network)
        p = self.stage_height(boundary, self.activation(boundary, row))
        second, extra, _ = p1.proposal(network, parent=p, roster=supported, report=p1.REPORT2, spec=p1.SPEC2)
        generators = dict(families.GENERATOR_1)
        del generators[10]
        with patch.object(families, "GENERATOR_1", generators):
            boundary, row = self.lock(p, second, self.tokenizer | extra, network=network)
            self.assertEqual(row.status, 2)
            # The trusted checkpoint skips empty delivery windows before the lock.
            through = boundary.height - (boundary.height - outcome.FINALITY) % outcome.WINDOW
            boundary = replace(boundary, outcome_difficulty=replace(boundary.outcome_difficulty, last_update=through))
            with self.assertRaisesRegex(Pending, "unsupported outcome family 10 generator 1"):
                checked_activation(network, boundary, {})
        selected = checked_activation(network, boundary, {})
        self.assertEqual(selected.transition.outcome, 0)
        installed = self.stage_height(boundary, selected)
        self.assertEqual(installed.book.exams.base.registry, supported)
        plan = outcome.FrozenPlan(supported, outcome.Plan(1, (0,) * len(supported.families)))
        draw = Policy1Draw.from_view(Z, View(installed.book.exams.base), plan)
        position = next(band.first for band in draw.schedule.bands if band.family.id == 10)
        with JobExecution.for_test(installed.book.settings, tokenizer=tokenizer(), reserve=admitted) as jobs:
            ids = _answer(jobs.generated_job(draw, position))
            row = (F, [])
            with jobs.scorer(Model(), SCORER) as scorer:
                produced = jobs.score_endpoint(draw, position, scorer)
                for dispatch in (families.GENERATOR_1, generators, families.GENERATOR_1):
                    with patch.object(families, "GENERATOR_1", dispatch):
                        if 10 in dispatch:
                            jobs.check_endpoint(draw, position, row, ids)
                            self.assertEqual(jobs.score_endpoint(draw, position, scorer), produced)
                        else:
                            with self.assertRaisesRegex(Pending, "outcome family 10 generator 1"):
                                jobs.check_endpoint(draw, position, row, ids)
                            with self.assertRaisesRegex(Pending, "outcome family 10 generator 1"):
                                jobs.score_endpoint(draw, position, scorer)

    def test_predecessor_support_includes_held_off_families(self):
        from reference.py.nacre_ref import families

        disabled = outcome.Registry((*self.roster.families, outcome.Family(32)))
        net = Network._for_profile_tests(((self.roster, p1.REPORT, p1.SPEC), (disabled, p1.REPORT2, p1.SPEC2)))
        for id_ in (30, 31):
            staging.check_family_definitions(p1.registry(3, id_), net._test_profile.formats, net)
        book = net.parent.book.copy()
        book.accounts[self.author.account] = self.funded.book.accounts[self.author.account]
        funded = replace(net.parent, book=book)
        first, extra, _ = p1.proposal(net, parent=funded, roster=self.roster)
        boundary, row = self.lock(funded, first, self.tokenizer | extra, network=net)
        p = self.stage_height(boundary, self.activation(boundary, row))
        action, extra, _ = p1.proposal(net, parent=p, roster=disabled, report=p1.REPORT2, spec=p1.SPEC2)
        postings = upgrade.Postings(net, self.tokenizer | extra, p.rules, p.book)
        with patch.object(families, "GENERATOR_1", dict(families.GENERATOR_1) | {32: families.GENERATOR_1[0]}):
            postings.prepare(p.book, action.proposal, p.rules)
            with self.assertRaisesRegex(ValueError, "unsupported outcome definition 32 generator 1 class 0"):
                staging.validate(postings, p.book, p, action.proposal, p.rules)
        large_id = 1 << 40
        extra_defs = Network._for_profile_tests(((self.roster, p1.REPORT, p1.SPEC),),
                                               family_definitions=((large_id, 2, 1),))
        large = outcome.Registry((*self.roster.families, outcome.Family(large_id, 2, 1)))
        staging.check_family_definitions(large, extra_defs._test_profile.formats, extra_defs)

    def migration_parent(self):
        p = self.stage_height(self.boundary, self.activation(self.boundary, self.row))
        difficulty = outcome.Difficulty(outcome.Plan(2, (1, 0, 0, 2) + (0,) * 28), p.height, p.height)
        return replace(p, outcome_difficulty=difficulty,
                       controller=replace(p.controller, capacity=capacity.Capacity(score=5, positions=1)))

    def test_migration_post_preflight_in_first_enabling_block(self):
        from reference.py.nacre_ref.model import Model
        from reference.py.nacre_ref.nbe import blob

        p = self.boundary
        activation = self.activation(p, self.row)
        installed, _, _, _ = start_block(p, activation)
        self.assertIsNone(p.outcome_plan())
        self.assertEqual(p.outcome_successor(installed.exams.base, p.height + 1).plan,
                         outcome.Plan(0, (0,) * 32))
        profile = p.model.profile
        field = next((i, 0) for i, tensor in enumerate(profile.layout) if tensor.length(0) == 65536)
        candidate = Model(profile, dict(p.model.fields) | {field: b"\x01" + bytes(262143)})
        rules = activation.transition.rules
        chunk_id, raw = next(iter(candidate.chunks.items()))
        chunk = V1 + blob(raw)
        transform = b"mapping zero, one field"
        transform_id = H("migration-transform", transform)
        inventory = root((chunk_id + u32(len(raw)),))
        artifact = (V1 + rules + candidate.id + transform_id + rules + inventory
                    + u64(len(candidate.manifest) + len(chunk)) + u64(2) + u8(0))
        mid = H("migration", artifact)
        action, objects, _ = p1.proposal(self.net, parent=replace(p, rules=rules, book=installed),
                                         bridge=False, kind=2, spec=p1.SPEC2,
                                         roots_edit=lambda roots: roots | {mid})
        offset = len(V1) + 1 + len(p1.string("profile")) + 96
        action = replace(action, proposal=action.proposal[:offset] + option(mid) + action.proposal[offset + 1:])
        objects.update({(45, mid): artifact, (46, transform_id): transform,
                        (17, candidate.id): candidate.manifest, (16, chunk_id): chunk})
        postings = upgrade.Postings(self.net, self.tokenizer | objects, rules, installed)
        nonce = installed.accounts[self.author.account].lanes[0]
        tx = transactions.Tx(p.net, transactions.Participant(self.author.account, nonce=nonce), (action,),
                              400000, 0, p.height + 1, policy=1)
        book, result = transactions.settle(installed, (tx.signed(self.author),), p.net, p.height + 1,
                                           parent=p, policy=1, postings=postings)
        self.assertEqual([bill["status"] for bill in result["bills"]], [0])
        checked = book.staged[H("proposal", action.proposal)]
        self.assertEqual(staging.changes(p.model, checked.candidate), (1, 524288))

    @fake_work()
    def test_scheduled_active_migration_frames_both_outcomes(self):
        from tempfile import gettempdir

        from reference.py.nacre_ref import admission
        from reference.py.nacre_ref.model import Model
        from reference.py.nacre_ref.node_stream import PART_BYTES, Reservations, Resources
        from reference.py.nacre_ref.replay import _decode_isolated_body, migration_outcome
        from reference.py.nacre_ref.verification import Comparison
        from reference.py.tests.test_node_row_wire import wire_for

        p = self.migration_parent()
        first, *rest = p.model.profile.configs
        grown = Model(p.model.profile.reconfigure((replace(first, width=first.width + 16), *rest)))
        key = (6, "BlockTx")
        settings = p.book.settings | {key: (2, *p.book.settings[key][1:])}
        params = V1 + seq(parameters.encoded_rows(settings))
        resources = Reservations(lambda: Resources(memory=64 << 20), gettempdir())
        for candidate, diff in ((p.model, (0, 0)), (grown, (4, 21504))):
            transform = H("migration-transform", b"test")
            artifact = V1 + p.rules + candidate.id + transform + p.rules + root(()) + u64(len(candidate.manifest))
            artifact += u64(1) + u8(0)
            mid = H("migration", artifact)
            action, extra, _ = p1.proposal(self.net, parent=p, kind=2, bridge=False, spec=p1.SPEC2, params=params,
                                           roots_edit=lambda roots: roots | {mid})
            offset = len(V1) + 1 + len(p1.string("profile")) + 96
            action = replace(action, proposal=action.proposal[:offset] + option(mid) + action.proposal[offset + 1:])
            extra.update({(45, mid): artifact, (46, transform): b"test", (17, candidate.id): candidate.manifest})
            parent, _ = self.lock(p, action, self.tokenizer | extra)
            through = parent.height - (parent.height - outcome.FINALITY) % outcome.WINDOW
            parent = replace(parent, outcome_difficulty=replace(parent.outcome_difficulty, last_update=through))
            with patch.object(admission, "check_migration", wraps=admission.check_migration) as charge:
                attempt = checked_activation(self.net, parent, {})
            self.assertEqual((attempt.positions, attempt.raw), diff)
            self.assertEqual((parent.book.parameter(*key), attempt.settings[key][0]), (8192, 2))
            measured = (6007314844992, 6007684541760 if diff[0] else 6007314844992)
            self.assertEqual(charge.call_args.args[3], measured)
            worst = tuple(capacity.layout_prices(m.profile)[0] for m in (parent.model, candidate))
            self.assertEqual(worst, (7409885650816, 7410340110208 if diff[0] else 7409885650816))
            self.assertNotEqual(measured, worst)
            draw = attempt.migration_draw(parent, parent.net)
            self.assertEqual((draw.schedule.bands, draw.schedule.rows), ((), outcome.BASE_ROWS))
            rows = wire_for([Comparison(0, draw, parent.model, candidate)])
            txs = tuple(transactions.Tx(parent.net, transactions.Participant(self.author.account, nonce=i),
                                        ((self.producer, 7),), 500000, 0, parent.height + 1, policy=1)
                        for i in range(3))
            signed = tuple(tx.signed(self.author) for tx in txs)
            witness = tuple(H("tx-witness", transactions.witness_bundle(raw, transactions.ExamLimits(policy=1)))
                            for raw in signed)

            def wire(resolved, transition, count):
                # The large lists exercise framing before transaction ordering and settlement.
                copies, extra = divmod(count, len(signed))
                body = (u16(7) + b"\0" + seq(signed * copies + signed[:extra])
                        + b"\1" + H("transition", transition.encode()) + b"\0" + rows.raw)
                template = self.header(parent, resolved.column(parent), body)
                header = TestHeader(**{field.name: getattr(template, field.name) for field in fields(template)})
                ids = tuple(tx.id for tx in txs)
                parts = (body[at:at + PART_BYTES] for at in range(0, len(body), PART_BYTES))
                return body, replace(header, item_count=rows.count, item_root=rows.root,
                                     model=resolved.transition.model, tx_count=count, part_root=root(parts),
                                     tx_root=root(ids * copies + ids[:extra]),
                                     witness_root=root(witness * copies + witness[:extra]))

            for passed in (True, False):
                resolved = migration_outcome(parent, attempt, passed)
                other = migration_outcome(parent, attempt, not passed)
                column = resolved.column(parent)
                for transition in (resolved.transition, other.transition):
                    body, header = wire(resolved, transition, 2)
                    header = header.mine(ids=parent.ids)
                    with self.subTest(diff=diff, passed=passed, transition=transition.outcome):
                        self.assertEqual(selected_header(parent, header.encode(), attempt, network=self.net)[1], column)
                        if transition != resolved.transition:
                            with self.assertRaisesRegex(ValueError, "scheduled transition"):
                                replay(self.net, parent, body, header=header.encode())
                        else:
                            _decode_isolated_body(parent, body, header, attempt, resources)
                if diff[0]:
                    body, header = wire(resolved, resolved.transition, 2)
                    with self.assertRaisesRegex(ValueError, "migration header commitments"):
                        _decode_isolated_body(parent, body, replace(header, model=other.transition.model),
                                              attempt, resources)
                counts = (1, 2, 3) if passed or not diff[0] else (1, 2, 3, 8191, 8192, 8193)
                limit = 2 if passed else 8192
                for count in counts:
                    body, header = wire(resolved, resolved.transition, count)
                    with self.subTest(diff=diff, passed=passed, count=count):
                        if count > limit:
                            for choice in (attempt, resolved):
                                with self.assertRaisesRegex(ValueError, "transaction count"):
                                    selected_header(parent, header.encode(), choice, network=self.net)
                            with self.assertRaisesRegex(ValueError, "length"):
                                _decode_isolated_body(parent, body, header, resolved, resources)
                        else:
                            for choice in (attempt, resolved):
                                self.assertEqual(selected_header(parent, header.encode(), choice, network=self.net)[1],
                                                 column)
                            _decode_isolated_body(parent, body, header, resolved, resources)
                        self.assertEqual(resources._used, [0, 0, 0])

    def test_active_migration_review_bound_neighbors(self):
        p = self.migration_parent()
        stage = self.boundary.book.staged[self.row.id].stage_usage
        defaults = dict(raw=0, positions=0, work=2, cap=upgrade.Caps().work)
        for field, limit, error in (
                ("raw", 17_179_869_184, "migration footprint"),
                ("positions", 32_768, "migration footprint"),
                ("work", 300_000_000_000_000, "migration job work"),
                ("cap", 162_653_617_348_824, "migration forward work")):
            for value in (limit - 1, limit, limit + 1):
                with self.subTest(field=field, value=value):
                    terms = defaults | {field: value}

                    def check():
                        return staging.migration_preflight(
                            p, p.model, stage, upgrade.Caps(work=terms["cap"]),
                            measured=(1, terms["work"] - 1), diff=(terms["positions"], terms["raw"]))

                    if (value < limit if field == "cap" else value > limit):
                        with self.assertRaisesRegex(ValueError, error):
                            check()
                    else:
                        self.assertEqual(check().work, terms["work"] + terms["positions"] * upgrade.POSITION)

    def test_active_migration_changed_layout_and_both_attempted_outcomes(self):
        from io import BytesIO

        from reference.py.nacre_ref.consensus import V7
        from reference.py.nacre_ref.exam import Scores, paired_test
        from reference.py.nacre_ref.model import Model
        from reference.py.nacre_ref.nbe import SpanReader
        from reference.py.nacre_ref.replay import migration_outcome, panel_prices, prices
        from reference.py.nacre_ref.verification import Comparison, ItemResult
        from reference.py.tests import test_node_framing as framing
        from reference.py.tests.test_node_row_wire import endpoint, recipes

        p = self.migration_parent()
        old = p.model
        first, *rest = old.profile.configs
        grown = Model(old.profile.reconfigure((replace(first, width=first.width + 16), *rest)))
        self.assertNotEqual(old.profile.layout, grown.profile.layout)
        diff = staging.changes(old, grown)
        self.assertTrue(all(diff))
        stage = self.boundary.book.staged[self.row.id].stage_usage
        attempt = Activation(Transition(self.row.id, Z, 0, p.rules, old.id, p.minimum), candidate=grown,
                             positions=diff[0], raw=diff[1], stage=stage)
        draw = attempt.migration_draw(p, p.net)
        pair = Comparison(0, draw, old, grown)
        measured = panel_prices((pair,))
        self.assertNotEqual(*measured)
        charge = staging.migration_preflight(p, grown, stage, upgrade.Caps(), measured=measured)
        self.assertEqual(charge.work, sum(measured) + diff[0] * upgrade.POSITION)
        self.assertLess(*charge.reserves)

        # Vary each branch's actual settings around its own reserve with unit work neighbors.
        score_key = (6, "ScoreUnit")
        for side, baseline, candidate in ((0, grown, old), (1, old, grown)):
            parent = replace(p, model=baseline)
            measured = panel_prices((Comparison(0, draw, baseline, candidate),))
            charge = staging.migration_preflight(parent, candidate, stage, upgrade.Caps(), measured=measured)
            self.assertGreater(charge.reserves[side], charge.reserves[1 - side])
            unit = 1 << parent.controller.capacity.score
            limit = (charge.reserves[side] + unit - 1) // unit * unit
            tight = dict(parent.book.settings)
            tight[score_key] = (limit // unit, *tight[score_key][1:])
            successor = parent.book.settings
            if side == 0:
                book = parent.book.copy()
                book.settings = tight
                parent = replace(parent, book=book, controller=replace(parent.controller,
                                                                       rules=staging.capacity_rules(tight)))
                self.assertEqual(prices(parent).block, limit)
            else:
                successor = tight
                self.assertEqual(prices(parent, rules=staging.capacity_rules(tight)).block, limit)
            for adjacent in (limit - 1, limit, limit + 1):
                with self.subTest(side=side, forward=adjacent, limit=limit):
                    adjusted = measured[0], measured[1] + adjacent - charge.reserves[side]

                    def check():
                        return staging.migration_preflight(parent, candidate, stage, upgrade.Caps(),
                                                           settings=successor, measured=adjusted)

                    if adjacent > limit:
                        with self.assertRaisesRegex(ValueError, "migration forward work"):
                            check()
                    else:
                        self.assertEqual(check().reserves[side], adjacent)

        pins = TestBlockPins(p.net, p.ids[0], *p.column.commitments, 65536, 8192)
        for should_pass in (True, False):
            items = []
            for pos, (kind, ordinal, cap) in enumerate(recipes(draw)):
                row = endpoint(kind, 1)
                guard = kind >= 17
                result = (0, []) if guard and not should_pass else row
                ids = (154820,) if cap else ()
                items.append(ItemResult(0, pos, kind, ordinal, row, result, ids, ids))
            selected = migration_outcome(p, attempt, should_pass)
            self.assertEqual((selected.transition.outcome, selected.transition.model, selected.candidate),
                             (int(not should_pass), grown.id if should_pass else old.id, grown))
            transition = H("transition", selected.transition.encode())
            body = V7 + b"\x00\x00\x01" + transition + b"\x00" + seq(item.encode(draw=draw) for item in items)
            item_root = root(pair.digest(item) for item in items)
            header = replace(framing.header(body, item_count=len(items), item_root=item_root),
                             net=p.net, genesis=p.ids[0], height=p.height + 1, parent=p.id,
                             rules=p.rules, parameters=p.column.parameters, pool=p.column.pool,
                             guards=p.column.suites, model=old.id)
            enclosure = len(header.encode()) + len(body)
            for limit in (enclosure - 1, enclosure, enclosure + 1):
                with self.subTest(outcome=selected.transition.outcome, enclosure=enclosure, limit=limit):
                    limits = replace(framing.LIMITS, block_bytes=limit)
                    resources = framing.Reservations(lambda: framing.Resources(1 << 24, 1 << 25, 8), "/tmp")

                    def package():
                        return framing.open_package(BytesIO(body), len(body), header, limits, resources, pins=pins,
                                                    payloads=None, transition=transition, migration=True)

                    if limit < enclosure:
                        with self.assertRaisesRegex(ValueError, "block envelope"):
                            with package():
                                self.fail("over-limit migration package")
                    else:
                        with package() as opened:
                            r = SpanReader(opened.ranges.rows, opened.ranges.rows.length)
                            decoded = [ItemResult.read_bound(r, pair, pos) for pos in range(len(items))]
                            r.finish()
                            self.assertEqual(decoded, items)
                            self.assertEqual(root(pair.digest(item) for item in decoded), item_root)
                            left = Scores(draw.id, old.id, [item.baseline for item in decoded])
                            right = Scores(draw.id, grown.id, [item.child for item in decoded])
                            verdict = paired_test(left, right, p.book.settings)
                            self.assertEqual(verdict["guards_pass"] and verdict["D"] >= 8 * verdict["se"],
                                             should_pass)
