"""Mined landing suffixes and archive-only full follower checks."""

import json
from dataclasses import replace
from os import environ
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from reference.py.node_landings import LandingArchive, Landings, exam_post, landing_inputs, register, signed_action
from reference.py.nacre_ref import admission, capacity, consensus, node_produce, replay, transactions, trials
from reference.py.nacre_ref.edits import fixture
from reference.py.nacre_ref.model import PINS
from reference.py.nacre_ref.nbe import H, V2, Z, root
from reference.py.nacre_ref.network import Network
from reference.py.nacre_ref.node_stream import Reservations, Resources
from reference.py.nacre_ref.outcome import Plan, Registry, score_outcomes
from reference.py.tests.test_node_isolated_profile import REPORT, SPEC, proposal, registry
from reference.py.tests import test_node_selection as selection


class LandingsTest(TestCase):
    @classmethod
    def setUpClass(cls):
        roster = registry(0)

        class Predecessor(selection.CheckedSelection):
            pass

        cls.net = Predecessor.net = Network._for_profile_tests(((roster, REPORT, SPEC),))
        cls.author = Predecessor.author = cls.net.keys["author-a"]
        cls.mining = cls.net.keys["producer"]
        cls.second = cls.net.keys["author-b"]
        cls.setup = Predecessor()
        tokenizer = Path(environ["NACRE_TEXT_TOKENIZER_DIR"])
        cls.tokenizer = {(35, bytes.fromhex(digest)): (tokenizer / file).read_bytes()
                         for (_, digest), file in zip(PINS, ("tokenizer.json", "tokenizer_config.json",
                                                             "chat_template.jinja"), strict=True)}
        p = cls.net.parent
        # An explicitly trusted setup boundary. The suffix must mine and check
        # the activation block and every subsequent block with real work.
        from reference.py.nacre_ref.ledger import Account
        from reference.py.nacre_ref.network import state
        book = p.book.copy()
        book.accounts[cls.author.account] = Account(50_000_000_000, cls.author.rule)
        book.accounts[cls.second.account] = Account(4_000_000, cls.second.rule)
        p = replace(p, book=book, state=state(None, cls.net.upgrade, p.minimum, book, book.total))
        post, objects, _ = proposal(cls.net, parent=p, roster=roster)
        cls.prepared, cls.enablement = cls.setup.lock(p, post, cls.tokenizer | objects)

    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))

    def resources(self):
        return Reservations(lambda: Resources(2**30, 2**30, 128), self.directory)

    def run_suffix(self, name, p):
        return Landings(self.net, p, self.author.account, LandingArchive(self.directory / name),
                        resources=self.resources())

    def cold(self, run, checkpoint, *, layout):
        run.finish(layout=layout)
        archive = LandingArchive(run.archive.path)
        return archive.follow(self.net, checkpoint, resources=self.resources())

    def test_zero_bond_empty_and_live_demand(self):
        self.assertEqual(self.net.parent.column.policy, 0)
        run = self.run_suffix("zero-bond", self.prepared)
        activated = run.block(self.prepared).child
        self.assertEqual((activated.column.policy, activated.outcome_plan().scale), (1, 0))
        self.assertEqual(activated.book.upgrade_receipts[self.enablement.id][-1], 0)
        p = run.block(activated).child
        anchor = p
        reg = register(p, self.author, replace(fixture(0), version=V2))
        p = run.block(p, registrations=(reg.commit.encode(),)).child
        terms = p.opened_trial
        self.assertEqual(terms.anchor, anchor.id)
        self.assertEqual([row.commit.id for row in p.registrations], [reg.commit.id])
        p = run.until(p, terms.trial.b - 1)
        self.assertGreaterEqual(p.height, terms.trial.f - 1)
        empty = run.block(p)
        accepted = run.block(p, openings=(reg,))
        child = accepted.child
        self.assertEqual((empty.child.header.item_count, empty.child.header.bond, empty.child.header.gain), (0, 0, 0))
        self.assertEqual((empty.child.header.item_root, empty.child.model.id, empty.child.target),
                         (root(()), p.model.id, p.target))
        self.assertEqual((child.header.item_count, child.header.bond, accepted.checked), (1544, 0, 1544))
        self.assertIsNone(child.header.score_auth)
        frozen_demand = consensus.target(anchor.successes, anchor.target, terms.trial.j, anchor.book.settings)
        self.assertEqual((frozen_demand, child.target), (17180, 8590))
        self.assertEqual(p.id, child.header.parent)
        self.assertEqual(child.improvements, p.improvements + 1)
        self.check_delay(p, terms, accepted)
        fresh = self.cold(run, self.prepared, layout="tiny, checked suffix from prepared test checkpoint")
        self.assertEqual(fresh.results[child.id].child.state, child.state)
        self.assertEqual(fresh.results[empty.child.id].checked, 0)
        if output := environ.get("NACRE_T2_WRITE_WIRE"):
            run.archive.wire_sample(Path(output) / "zero-bond", accepted, (reg,))
        path = run.archive.path / "payloads" / f"{H('edit-payload', reg.payload).hex()}.nbe"
        saved = path.read_bytes()
        path.unlink()
        with self.assertRaisesRegex(consensus.Pending, "missing archived input"):
            run.archive.follow(self.net, self.prepared, resources=self.resources())
        path.write_bytes(saved)
        self.assertEqual(run.archive.follow(self.net, self.prepared, resources=self.resources())
                         .results[child.id].child.state, child.state)

    def check_delay(self, parent, terms, result):
        view, draw, (_, ends, _) = replay.context(parent, terms.trial)
        s = terms.trial.s
        seed = trials.check_delay(terms.net, s, parent.ids[s], ends, segments=4, steps=32)
        self.assertEqual(seed, draw.seed)
        self.assertEqual(draw.pool, view.id)
        self.assertEqual(draw.id, result.table.pairs[0].draw.id)
        self.assertEqual(len(ends), 4)
        for index in range(len(ends)):
            with self.assertRaisesRegex(ValueError, "delay end"):
                trials.check_delay(terms.net, s, parent.ids[s], (*ends[:index], Z, *ends[index + 1:]),
                                   segments=4, steps=32)

    def scaled_checkpoint(self):
        base = self.run_suffix("activation", self.prepared).block(self.prepared).child
        return replace(base, controller=replace(base.controller, capacity=capacity.Capacity(score=1)),
                       outcome_difficulty=replace(base.outcome_difficulty, plan=Plan(1, (0,) * 32)))

    def test_funded_positive_scale_adjacent_and_omitted(self):
        checkpoint = self.scaled_checkpoint()
        run = self.run_suffix("funded", checkpoint)
        _, tx = signed_action(checkpoint, self.author, transactions.MiningGrantAction(self.mining.public, 60_000_000))
        funded = run.block(checkpoint, transactions=(tx,))
        self.assertEqual([row["status"] for row in funded.transactions["bills"]], [0])
        p = funded.child
        grant_id = p.book.mining_grant(self.author.account).id
        openings = tuple(register(p, key, replace(fixture(i), version=V2))
                         for i, key in enumerate((self.author, self.second)))
        p = run.block(p, registrations=tuple(sorted(row.commit.encode() for row in openings))).child
        terms = p.opened_trial
        p = run.until(p, terms.trial.b - 1)
        self.assertEqual({row.commit.id for row in p.registrations}, {row.commit.id for row in openings})
        backing = dict(mining_key=self.mining, grant_id=grant_id)
        both = run.block(p, openings=openings, **backing)
        _, draw, reveals, _ = landing_inputs(p, openings)
        successor = admission.Reveal.decode(reveals[1], terms.admission, policy=1).commit
        survivor = next(row for row in openings if row.commit.id == successor)
        reduced = run.block(p, openings=(survivor,), **backing)
        a, b = both.table.pairs
        c, = reduced.table.pairs
        width = draw.schedule.rows
        self.assertEqual(width, 1560)
        self.assertEqual((both.checked, reduced.checked, a.number, b.number, c.number), (2 * width, width, 1, 2, 1))
        self.assertEqual((a.draw.id, b.draw.id, c.draw.id), (draw.id,) * 3)
        self.assertEqual((a.before.id, b.before.id, c.before.id),
                         (p.model.id, a.after.id, p.model.id))
        self.assertNotEqual(b.after.id, c.after.id)
        self.assertNotEqual(both.child.header.item_root, reduced.child.header.item_root)
        left, right = both.table.commitments
        self.assertEqual(left.after_scores, right.before_scores)
        self.assertNotEqual(right.before_scores, reduced.table.commitments[0].before_scores)
        count_generated = 0
        for x, y in zip(both.table.iter_pair(0), both.table.iter_pair(1), strict=True):
            self.assertEqual((x.child, x.after_ids), (y.baseline, y.before_ids))
            count_generated += x.kind == 25
        self.assertEqual(count_generated, 16)
        self.assertEqual(both.child.header.bond, 50_771_604)
        self.assertEqual(both.child.book.mining_grant(self.author.account).locked, both.child.header.bond)
        self.check_delay(p, terms, both)
        fresh = self.cold(run, self.scaled_checkpoint(), layout="simulated inherited score exponent and positive plan")
        self.assertEqual(fresh.results[both.child.id].checked, 2 * width)
        self.assertEqual(fresh.results[reduced.child.id].checked, width)
        if output := environ.get("NACRE_T2_WRITE_WIRE"):
            run.archive.wire_sample(Path(output) / "funded", both, openings)

    def test_view_change_from_mined_open(self):
        checkpoint = self.scaled_checkpoint()
        run = self.run_suffix("view", checkpoint)
        post = exam_post(checkpoint)
        salt = H("exam-view", b"public fixture salt")
        seal = transactions.ExamSeal(post.base, post.kind, post.digest(salt), post.deposit)
        seal_id, tx = signed_action(checkpoint, self.author, seal)
        sealed = run.block(checkpoint, transactions=(tx,))
        self.assertEqual([row["status"] for row in sealed.transactions["bills"]], [0])
        anchor = sealed.child
        reg = register(anchor, self.author, replace(fixture(0), version=V2))
        entered = run.block(anchor, registrations=(reg.commit.encode(),)).child
        terms = entered.opened_trial
        close = run.until(entered, terms.trial.c)
        open_id, tx = signed_action(close, self.author, transactions.ExamOpen(seal_id, salt, post))
        opened = run.block(close, transactions=(tx,))
        self.assertEqual([row["status"] for row in opened.transactions["bills"]], [0])
        with_post = run.until(opened.child, terms.trial.b - 1)
        without_post = run.until(close, terms.trial.b - 1)
        live, draw, reveals, payloads = landing_inputs(with_post, (reg,))
        empty, other, stale, _ = landing_inputs(without_post, (reg,))
        self.assertEqual((live.posts, empty.posts), ((open_id,), ()))
        self.assertNotEqual(draw.id, other.id)
        # Control the seed to distinguish the View binding from the changed mined ancestry.
        isolated = terms.draw(draw.seed, empty)
        self.assertNotEqual(isolated.id, draw.id)
        for position in range(1544, draw.schedule.rows):
            self.assertEqual(draw.generated_job(position), isolated.generated_job(position))
        self.assertNotEqual(reveals, stale)
        with self.assertRaisesRegex(ValueError, "changed draw"):
            node_produce.prepare(self.net, without_post, self.author.account, openings=reveals,
                                 payloads=payloads, resources=self.resources())
        accepted = run.block(with_post, openings=(reg,))
        self.check_delay(with_post, terms, accepted)
        fresh = self.cold(run, self.scaled_checkpoint(), layout="simulated inherited score exponent and positive plan")
        self.assertEqual(fresh.results[accepted.child.id].table.pairs[0].draw.id, draw.id)

    def test_migration_success_and_measured_loss(self):
        from reference.py.node_landings import migration_inputs
        from reference.py.nacre_ref.model import Model
        from reference.py.nacre_ref.network import state
        from reference.py.nacre_ref.nbe import V1, option, string, u64
        from reference.py.nacre_ref.node_stats import paired_statistics
        from reference.py.tests.test_node_isolated_profile import SPEC2

        activated = self.run_suffix("migration-enable", self.prepared).block(self.prepared).child
        # The trusted lock setup skips ordinary blocks. Carry the activation
        # subsidy through its due event before constructing that checkpoint.
        book = activated.book.copy()
        for due_height in sorted({height for height, _ in book.due}):
            book.begin(due_height, None)
        wire = state(None, H("upgrade-state", V1 + activated.rules + b"\0"), activated.minimum, book, book.total,
                     activated.base, activated.opening, activated.tail)
        activation = replace(activated, book=book, state=wire)
        for passes in (True, False):
            with self.subTest(passes=passes):
                p = activation
                if passes:
                    first, *rest = p.model.profile.configs
                    candidate = Model(p.model.profile.reconfigure((replace(first, width=first.width + 16), *rest)))
                else:
                    candidate = p.model
                    edit = replace(fixture(0), version=V2)
                    model, _ = edit.apply(p.model, p.height, edit.declaration(p.height))
                    p = replace(p, model=model, state=state(None, H("upgrade-state", V1 + p.rules + b"\0"),
                                                            model.size, p.book, p.supply, p.base))
                artifact_id, inputs = migration_inputs(p, candidate, b"isolated migration mapping 0")
                action, detached, successor = proposal(self.net, parent=p, kind=2, bridge=False, spec=SPEC2,
                                                       roots_edit=lambda ids: ids | {artifact_id})
                at = len(V1) + 1 + len(string("profile")) + 96
                action = replace(action, proposal=action.proposal[:at] + option(artifact_id) + action.proposal[at + 1:])
                boundary, locked = self.setup.lock(p, action, self.tokenizer | detached | inputs)
                run = self.run_suffix(f"migration-{int(passes)}", boundary)
                result = run.block(boundary, staged=detached | inputs)
                child = result.child
                pair, = result.table.pairs
                stats = paired_statistics(pair, result.table.iter_pair(0), boundary.book.settings)
                self.assertEqual((pair.number, pair.draw.schedule.rows, pair.draw.schedule.bands), (0, 1544, ()))
                self.assertEqual(pair.draw.pool, boundary.column.pool)
                self.assertEqual(pair.draw.seed, H("migration-draw", V1 + child.net + locked.id + boundary.id))
                self.assertEqual((child.header.item_count, result.checked, result.gross, child.header.gain),
                                 (1544, 1544, 0, 0))
                self.assertEqual((child.target, child.improvements, child.outcome_baseline, child.delivery),
                                 (boundary.target, boundary.improvements, (), capacity.Delivery()))
                if passes:
                    self.assertEqual((stats["D"], stats["se"], stats["guards_pass"]), (0, 0, True))
                    self.assertEqual((stats["threshold"], stats["quality_pass"]), (0, True))
                    self.assertEqual((child.model.id, child.rules), (candidate.id, successor))
                else:
                    self.assertLess(stats["D"], 0)
                    self.assertEqual((child.model.id, child.rules), (boundary.model.id, boundary.rules))
                self.assertEqual(child.book.upgrade_receipts[locked.id],
                                 V1 + u64(child.height) + locked.id + bytes((int(not passes),)))
                recovered = self.cold(run, boundary, layout="tiny, mined migration from locked test checkpoint")
                self.assertEqual(recovered.tip.id, child.id)


class SimulatedLandings(TestCase):
    def test_retrieval_answer_credit_threshold(self):
        path = Path(__file__).resolve().parents[2] / "traces-node/landings/simulated-retrieval.json"
        roster = registry(*range(len(Registry.launch().families)))
        schedule = Plan(1, (0,) * len(roster.families)).schedule(roster)
        self.assertEqual(schedule.rows, 2104)
        for wins, quality, se, threshold, passed in json.loads(path.read_bytes()):
            counts = ((wins if band.family.id == 3 else 0, 0, 0) for band in schedule.bands)
            (before, after), standard_error, guards = score_outcomes(schedule, (0, 0), 0, counts)
            self.assertEqual((before, after - before, standard_error, guards), (0, quality, se, True))
            self.assertEqual(4295 + 8 * standard_error, threshold)
            self.assertEqual(quality >= threshold, bool(passed))
