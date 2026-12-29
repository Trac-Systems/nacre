"""Profile selection and proposal staging through the Python reference."""
from dataclasses import replace
from pathlib import Path
import sys
from threading import Event, Thread
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import families, outcome, parameters, staging, transactions, upgrade
from reference.py.nacre_ref.catalog import Policy1Catalog, normalized_id
from reference.py.nacre_ref.consensus import Pending, Rejection, Transition
from reference.py.nacre_ref.families import history
from reference.py.nacre_ref.guards import fixture_text
from reference.py.nacre_ref.ledger import Account
from reference.py.nacre_ref.model import Model, PINS, PRODUCTION
from reference.py.nacre_ref.nbe import H, NONE, V1, V2, Z, option, seq, string, u8, u32, u64, varint
from reference.py.nacre_ref.network import Network, TINY_GENESIS, check_genesis_profile, state
from reference.py.nacre_ref.replay import _StagedInputs, checked_activation
from reference.py.nacre_ref.scorer import SCORER, SCORER2
from reference.py.tests.test_upgrades import checkpoint_at

REPORT = b"isolated measurement report\n"
SPEC = b"isolated predecessor/successor difference, rights and sourcing\n"
REPORT2 = b"isolated follow-up report\n"
SPEC2 = b"isolated follow-up difference, rights and sourcing\n"
BRIDGE_FIELDS = ("prior", "pool", "evidence")


def registry(*enabled):
    return outcome.Registry(tuple(replace(f, enabled=f.id in enabled) for f in outcome.Registry.launch().families))


def proposal(net, *, parent=None, roster=None, report=REPORT, spec=SPEC, bridge=True, kind=0,
             pool=None, params=None, formats=None, roots_edit=lambda roots: roots, bit=1):
    parent = net.parent if parent is None else parent
    active = staging._active(net, parent.book)
    old = active[41, parent.rules]
    direct = {k: old[34+32*i:66+32*i] for i, k in enumerate(staging.DIRECT)}
    objects = {}

    def put(k, raw):
        digest = H(staging.TAGS[k], raw)
        objects[k, digest] = raw
        return digest

    direct[43] = put(43, spec)
    if formats is not None:
        direct[42] = put(42, formats)
    if roster is not None:
        base_raw = active[30, direct[30]]
        previous = getattr(parent.book.exams.base, "registry", None)
        if previous is not None:
            base_raw = V2 + bytes(3) + base_raw[5:-previous.extension_bytes()]
        if pool is None:
            pool = outcome.policy1_pool(base_raw, roster)
        if params is None:
            params = parameters.table(puzzle=parameters.PUZZLE, active=True)
    if pool is not None:
        direct[30] = put(30, pool)
    if params is not None:
        direct[32] = put(32, params)
    bridge_id = None
    if bridge:
        evidence = put(43, report)
        value = outcome.ExamBridge(parent.rules, direct[30], evidence).encode()
        bridge_id = put(73, value if bridge is True else bridge(value))
    raw = V1 + parent.rules + b"".join(direct.values()) + option(bridge_id)
    successor = put(41, raw)
    roots = {successor, *direct.values()}
    if bridge_id is not None:
        roots.add(bridge_id)
    start = ((parent.height + 1 + upgrade.WINDOW - 1) // upgrade.WINDOW + 1) * upgrade.WINDOW + 1
    action = upgrade.Propose(V1 + u8(kind) + string("profile") + direct[43] + parent.rules + successor
                             + NONE + seq(sorted(roots_edit(roots))) + u8(bit) + u64(start)
                             + u64(start + upgrade.WINDOW) + u32(1))
    return action, objects, successor


def path_visits(objects, successor, *, prior, bridge, evidence):
    """Independent BFS using each record's own wire layout, with no staging cache."""
    from reference.py.nacre_ref.nbe import Reader

    def edges(kind, raw):
        r = Reader(raw)
        if kind == 41:
            assert raw[2:34] == prior
            return tuple(zip(staging.DIRECT, (raw[i:i+32] for i in range(34, 290, 32)))) + ((73, bridge),)
        if kind == 73:
            assert raw[2:34] == prior
            return (30, raw[34:66]), (43, evidence)
        if kind == 42:
            return tuple((44, raw[i:i+32]) for i in range(6, 565 - 2, 35))
        if kind == 34:
            return tuple((35, raw[i:i+32]) for i in range(11, 123, 40))
        if kind == 36:
            return (37, raw[2:34]), (38, raw[34:66])
        if kind not in range(25, 31):
            return ()
        r.take(2)
        if kind == 25:
            for _ in range(5):
                r.blob(2048)
            return [(24, r.take(32)) for _ in range(3)]
        if kind == 26:
            sources = [(25, r.take(32)) for _ in range(r.varint())]
            return [*sources, (24, r.take(32))]
        if kind == 27:
            r.take(32)
            sources = [(25, r.take(32)) for _ in range(r.varint())]
            if r.uint(1) < 7:
                sources.append((26, r.take(32)))
            return sources
        if kind == 28:
            r.take(1)
            return [(27, r.take(64)[32:]) for _ in range(r.varint())]
        if kind == 30:
            r.take(3)
        shards = []
        for _ in range(r.varint()):
            r.take(5)
            shards.extend((28, r.take(32)) for _ in range(r.varint()))
        return [*shards, (29, r.take(32))] if kind == 30 else shards

    frontier = [(41, successor)]
    visits = {}
    while frontier:
        following = set()
        for key in frontier:
            raw = objects[key]
            visits[key] = len(raw)
            following.update(edges(key[0], raw))
        frontier = sorted(following - visits.keys())
    return tuple(visits.items())


class ProfileStaging(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.roster = registry(0, 3)
        cls.next_roster = outcome.Registry((*registry(3).families, outcome.Family(32, enabled=True)))
        cls.net = Network._for_profile_tests(((cls.roster, REPORT, SPEC), (cls.next_roster, REPORT2, SPEC2)))
        cls.unapproved = Network()
        tokenizer = Path(sys.prefix).parent / ".local" / "inputs" / "tokenizer"
        cls.tokenizer = {(35, bytes.fromhex(digest)): (tokenizer / name).read_bytes()
                         for (_, digest), name in zip(PINS, ("tokenizer.json", "tokenizer_config.json",
                                                             "chat_template.jinja"), strict=True)}

    def setUp(self):
        # history imports the dispatcher functions by name.
        for module in (families, history):
            for name in ("generate", "check"):
                guard = patch.object(module, name, side_effect=AssertionError(f"family {name} during staging"))
                guard.start()
                self.addCleanup(guard.stop)

    def validate(self, net, action, objects, *, parent=None, caps=None, postings=None):
        parent = net.parent if parent is None else parent
        if postings is None:
            postings = upgrade.Postings(net, objects, parent.rules, parent.book)
        if caps is not None:
            postings.stage = upgrade.Stage(caps)
        postings.prepare(parent.book, action.proposal, parent.rules)
        return staging.validate(postings, parent.book, parent, action.proposal, parent.rules)

    def signed(self, net, parent, action, objects, *, extra=(), postings=None):
        author = net.keys["author-a"]
        tx = transactions.Tx(parent.net, transactions.Participant(author.account), (action, *extra),
                             400000, 0, parent.height + 1)
        postings = postings or upgrade.Postings(net, objects, parent.rules, parent.book)
        return transactions.settle(parent.book, (tx.signed(author),), parent.net, parent.height + 1,
                                   parent=parent, postings=postings)

    def funded(self):
        p = self.net.parent
        author = self.net.keys["author-a"]
        book = p.book.copy()
        book.accounts[author.account] = Account(50_000_000_000, author.rule)
        return replace(p, book=book)

    def test_exact_profiles_and_genesis(self):
        self.assertEqual(self.unapproved.parent.id.hex(), TINY_GENESIS)
        self.assertEqual(self.net.parent.id.hex(), "8bd50e049837ff3eec45ba0e26f7dca20f16a47f2916de3e6f57eb5fb9381eaa")
        for enabled, puzzle, digest in (
                (False, None, parameters.DEFAULT_ID), (False, parameters.PUZZLE, parameters.TINY_ID),
                (True, None, "a70a7438da211be1c41a654e83a447c998f51d2a9b0accb35431daa15f63f4fb"),
                (True, parameters.PUZZLE, "8c283c58a9fcf35cb85badd88fb4b5f26ae8adea2ed0d062a68e05e3203c58b7")):
            raw = parameters.table(puzzle=puzzle, active=enabled)
            self.assertEqual((len(raw), raw[:4], H("parameters", raw).hex()), (11911, b"\x01\0\xae\x01", digest))
            self.assertEqual(len(parameters.decode(raw)), 174)
        p = self.net.parent
        pool = staging._active(self.net, p.book)[30, self.net.pool]
        for model, score in ((p.model, SCORER), (Model(PRODUCTION), SCORER2)):
            check_genesis_profile(p.book.settings, pool, None, model, score)
        with self.assertRaisesRegex(ValueError, "genesis scorer profile"):
            check_genesis_profile(p.book.settings, pool, None, p.model, SCORER2)
        with self.assertRaisesRegex(ValueError, "prepared genesis profile"):
            check_genesis_profile(p.book.settings, pool, Z, p.model, SCORER)
        with self.assertRaisesRegex(ValueError, "prepared genesis profile"):
            check_genesis_profile(parameters.decode(parameters.table(active=True)), pool, None, p.model, SCORER)

    def test_parameter_shape_and_profile_neighbors(self):
        raw = parameters.table()
        for count in (173, 174, 175):
            with self.subTest(count=count):
                changed = raw[:2] + varint(count) + raw[4:]
                if count == 174:
                    self.assertEqual(parameters.decode(changed), parameters.decode(raw))
                else:
                    with self.assertRaisesRegex(ValueError, "parameter row count|length"):
                        parameters.decode(changed)
        for changed in (raw[:-1], raw + b"\0"):
            with self.assertRaisesRegex(ValueError, "parameter table shape"):
                parameters.decode(changed)
        for version in (5, 6, 7, 8):
            for flag in (0, 1, 2):
                rows = parameters.inventory(active=flag == 1)
                rows[parameters.BLOCK_VERSION] = (version, version, version, "version")
                rows[parameters.OUTCOME_FLAG] = (flag, 0, 1, "flag")
                data = V1 + seq(parameters.encoded_rows(rows))
                with self.subTest(version=version, flag=flag):
                    if (version, flag) in ((6, 0), (7, 1)):
                        self.assertEqual(parameters.decode(data), rows)
                    else:
                        with self.assertRaisesRegex(ValueError, "parameter schema|parameter range"):
                            parameters.decode(data)
        rows = parameters.encoded_rows(parameters.inventory())
        twins = next(i for i, (a, b) in enumerate(zip(rows, rows[1:])) if len(a) == len(b))
        with self.assertRaisesRegex(ValueError, "parameter row order"):
            parameters.decode(V1 + seq([*rows[:twins+1], rows[twins], *rows[twins+2:]]))
        for field in ("SampleNumerator", "SampleDenominator", "SampleMin"):
            active = parameters.inventory(active=True)
            value, low, high, unit = active[6, field]
            for candidate in (value - 1, value, value + 1):
                active[6, field] = candidate, low, high, unit
                raw = V1 + seq(parameters.encoded_rows(active))
                with self.subTest(field=field, candidate=candidate):
                    if candidate == value:
                        self.assertEqual(parameters.decode(raw), active)
                    else:
                        with self.assertRaisesRegex(ValueError, "outcome sample settings|parameter range"):
                            parameters.decode(raw)

    def test_enablement_keeps_exact_parameter_and_definition_pins(self):
        net = self.net
        p = net.parent
        active = parameters.decode(parameters.table(puzzle=parameters.PUZZLE, active=True))
        field = 6, "HeaderBytes"
        current, low, high, unit = active[field]
        for delta in (-1, 0, 1):
            active[field] = current + delta, low, high, unit
            action, detached, _ = proposal(net, roster=self.roster, params=V1 + seq(parameters.encoded_rows(active)))
            objects = self.tokenizer | detached
            postings = upgrade.Postings(net, objects, net.rules, p.book)
            if delta:
                with self.assertRaisesRegex(ValueError, "enablement parameter changes"):
                    self.validate(net, action, objects, postings=postings)
                self.assertEqual(next(reversed(postings.stage.attempted))[0], 32)
            else:
                self.assertEqual(self.validate(net, action, objects, postings=postings).settings, active)

        # A valid table with the same change relative to a different predecessor is still unapproved.
        original = staging._active(net, p.book)
        prior_settings = dict(p.book.settings)
        prior_settings[field] = active[field]
        prior_table = V1 + seq(parameters.encoded_rows(prior_settings))
        prior_params = H("parameters", prior_table)
        prior_rule = original[41, net.rules]
        prior_rule = prior_rule[:98] + prior_params + prior_rule[130:]
        prior_id = H("rules", prior_rule)
        changed_book = p.book.copy()
        changed_book.active_data = original | {(41, prior_id): prior_rule, (32, prior_params): prior_table}
        changed_book.settings = prior_settings
        prior = replace(p, book=changed_book, rules=prior_id)
        action, detached, _ = proposal(net, parent=prior, roster=self.roster,
                                      params=V1 + seq(parameters.encoded_rows(active)))
        with self.assertRaisesRegex(ValueError, "exam bridge parameter pins"):
            self.validate(net, action, self.tokenizer | detached, parent=prior)

        formats = original[42, net._test_profile.formats]
        for count in (15, 16, 17):
            raw = formats[:2] + u8(count) + formats[3:]
            if count == 16:
                self.assertEqual(len(tuple(staging._edges(42, raw))), 16)
            else:
                with self.assertRaisesRegex(ValueError, "format count|length"):
                    tuple(staging._edges(42, raw))
        modified_formats = formats[:4] + u8(formats[4] - 1) + formats[5:]
        action, detached, rid = proposal(net, roster=self.roster, formats=modified_formats)
        postings = upgrade.Postings(net, detached, net.rules, p.book)
        with self.assertRaisesRegex(ValueError, "successor role binding"):
            self.validate(net, action, detached, postings=postings)
        self.assertEqual(list(postings.stage.attempted), [(41, rid)])

    def test_staged_bridge_closure_and_signed_rollback(self):
        p = self.funded()
        action, detached, rid = proposal(self.net, parent=p, roster=self.roster)
        objects = self.tokenizer | detached
        postings = upgrade.Postings(self.net, objects, p.rules, p.book)
        book, result = self.signed(self.net, p, action, objects, postings=postings)
        self.assertEqual([row["status"] for row in result["bills"]], [0])
        pid = H("proposal", action.proposal)
        checked = book.staged[pid]
        self.assertEqual(checked.profile, "active")
        self.assertEqual(checked.catalog.registry, self.roster)
        self.assertEqual(list(checked.difference()), [])
        self.assertEqual({key for key, row in checked.settings.items() if p.book.settings[key] != row},
                         parameters.ENABLEMENT_ROWS)
        bridge, = (digest for kind, digest in detached if kind == 73)
        report = H("upgrade-spec", REPORT)
        rebuilt = path_visits(staging._active(self.net, p.book) | objects, rid, prior=p.rules,
                              bridge=bridge, evidence=report)
        self.assertEqual(checked.visits, rebuilt)
        self.assertEqual(checked.stage_usage, (24_316_587, 7_341, 7_360))
        ordered = b"".join(u8(kind) + digest + u64(length) for (kind, digest), length in checked.visits)
        self.assertEqual(len(ordered), 300_981)
        self.assertEqual(H("upgrade-spec", ordered).hex(),
                         "5292bcf516a87b678fd2ad89440493a875b7b1c633aeb0a60e767077aa4417cc")
        self.assertEqual(tuple(postings.stage.attempted.items()), rebuilt)
        self.assertEqual(checked.stage_usage, tuple(postings.stage.totals))
        with patch.object(staging.CatalogTraversal, "visit", side_effect=AssertionError("duplicate traversal")):
            repeated = self.validate(self.net, action, objects, parent=p, postings=postings)
        self.assertEqual(repeated.visits, rebuilt)
        pool_key, = (key for key in detached if key[0] == 30)
        restored = dict(objects)
        del restored[pool_key]
        retry = upgrade.Postings(self.net, restored, p.rules, p.book)
        with self.assertRaisesRegex(Pending, "unavailable kind 30"):
            self.validate(self.net, action, restored, parent=p, postings=retry)
        restored[pool_key] = objects[pool_key]
        self.assertEqual(self.validate(self.net, action, restored, parent=p, postings=retry).visits, rebuilt)
        reverted, result = self.signed(self.net, p, action, objects, postings=postings,
                                       extra=((self.net.keys["author-b"].account, 0),))
        self.assertEqual([row["status"] for row in result["bills"]], [1])
        self.assertFalse(reverted.proposals or reverted.staged or p.book.proposals or p.book.staged)
        self.assertEqual(tuple(postings.stage.attempted.items()), rebuilt)
        fresh, _ = self.signed(self.net, p, action, objects)
        self.assertEqual(fresh.committed_root(), book.committed_root())
        self.assertEqual(fresh.staged[pid].visits, checked.visits)
        self.assertEqual(p.book.settings[parameters.OUTCOME_FLAG][0], 0)

    def test_paid_counterpart_pins_at_staging_and_reopen(self):
        approval = ((self.roster, REPORT, SPEC),)
        for kind in (7, 9, 16, 24):
            entry = next(row for row in self.net.catalog.entries[kind]
                         if normalized_id(u8(kind) + row.data) != row.family)
            normalized = normalized_id(u8(kind) + entry.data)
            for pin in (entry.family, normalized):
                with self.subTest(kind=kind, pin=pin.hex()):
                    net = Network._for_profile_tests(approval, counterparts=(pin,))
                    action, detached, _ = proposal(net, roster=self.roster)
                    objects = self.tokenizer | detached
                    pool, = (digest for role, digest in detached if role == 30)

                    def reopen(closure):
                        return Policy1Catalog.load_for_test(pool, net.guards, closure.__getitem__, fixture_text,
                                                            registry=self.roster, counterparts=(pin,))

                    if kind < 17:
                        with self.assertRaisesRegex(ValueError, "stored outcome counterpart in paid material"):
                            self.validate(net, action, objects)
                        with self.assertRaisesRegex(ValueError, "stored outcome counterpart in paid material"):
                            reopen(staging._active(net, net.parent.book) | objects)
                    else:
                        checked = self.validate(net, action, objects)
                        self.assertEqual(checked.catalog.counterparts, frozenset((pin,)))
                        self.assertIn(entry.family, checked.catalog.normalized_originals[normalized])
                        self.assertIn(entry.family, {row.family for row in checked.catalog.entries[kind]})
                        self.assertEqual(reopen(checked.data), checked.catalog)
                        with self.assertRaises(TypeError):
                            checked.catalog.normalized_originals[normalized] = frozenset()
                        self.assertIsInstance(checked.catalog.novelty.copies, frozenset)

    def test_no_approval_and_predecessor_only(self):
        net = self.unapproved
        action, objects, rid = proposal(net, roster=self.roster)
        postings = upgrade.Postings(net, objects, net.rules, net.parent.book)
        with self.assertRaisesRegex(ValueError, "no approved answer credit"):
            self.validate(net, action, objects, postings=postings)
        self.assertEqual(list(postings.stage.attempted), [(41, rid)])

    def test_rebound_bridge_field_neighbors_and_missing_report(self):
        p = self.net.parent
        for name, pos in zip(BRIDGE_FIELDS, (2, 34, 66), strict=True):
            for delta in (-1, 0, 1):
                def bridge(raw):
                    original = int.from_bytes(raw[pos:pos+32], "little")
                    return raw[:pos] + (original + delta).to_bytes(32, "little") + raw[pos+32:]
                action, detached, _ = proposal(self.net, roster=self.roster, bridge=bridge)
                objects = self.tokenizer | detached
                postings = upgrade.Postings(self.net, objects, p.rules, p.book)
                marker = {"prior": "predecessor", "pool": "Pool", "evidence": "evidence pin"}[name]
                with self.subTest(field=name, delta=delta):
                    if delta:
                        with self.assertRaisesRegex(ValueError, "exam bridge " + marker):
                            self.validate(self.net, action, objects, postings=postings)
                        self.assertEqual(next(reversed(postings.stage.attempted))[0], 73)
                    else:
                        self.assertEqual(len(self.validate(self.net, action, objects).data[73,
                            next(digest for kind, digest in detached if kind == 73)]), 100)
        action, objects, _ = proposal(self.net, roster=self.roster)
        key = 43, H("upgrade-spec", REPORT)
        for wrong in (None, b"different bytes"):
            candidate = self.tokenizer | objects | {key: wrong}
            postings = upgrade.Postings(self.net, candidate, p.rules, p.book)
            with self.assertRaisesRegex(Pending, "unavailable kind 43"):
                self.validate(self.net, action, candidate, postings=postings)
            self.assertNotIn(key, postings.stage.attempted)
            self.assertEqual(self.validate(self.net, action, self.tokenizer | objects).profile, "active")

    def test_report_encoding_and_document_limit_at_charged_visit(self):
        for report in (b"", b"x", b"xy", b"\xff", b"x" * (1048576-1), b"x" * 1048576, b"x" * (1048576+1)):
            with self.subTest(length=len(report), first=report[:1]):
                spec = report if report == b"x" else SPEC
                net = Network._for_profile_tests(((self.roster, report, spec),))
                action, detached, _ = proposal(net, roster=self.roster, report=report, spec=spec)
                objects = self.tokenizer | detached
                p = net.parent
                postings = upgrade.Postings(net, objects, p.rules, p.book)
                key = 43, H("upgrade-spec", report)
                if report in (b"x", b"xy") or len(report) in (1048575, 1048576):
                    checked = self.validate(net, action, objects, postings=postings)
                    self.assertEqual(checked.data[key], report)
                    self.assertEqual(sum(item == key for item, _ in checked.visits), 1)
                else:
                    with self.assertRaisesRegex(ValueError, "DocumentBytes|utf-8|invalid encoding"):
                        self.validate(net, action, objects, postings=postings)
                    self.assertEqual(next(reversed(postings.stage.attempted)), key)
                self.assertEqual(postings.stage.attempted[key], len(report))

    def test_scheduled_profile_boundary_and_active_registry(self):
        from reference.py.nacre_ref.replay import Activation, start_block

        self.net = Network._for_profile_tests(((self.roster, REPORT, SPEC), (self.next_roster, REPORT2, SPEC2)),
                                              family_definitions=((32, 1, 0),))
        p = self.funded()
        action, detached, rid = proposal(self.net, parent=p, roster=self.roster)
        objects = self.tokenizer | detached
        book, result = self.signed(self.net, p, action, objects)
        self.assertEqual(result["bills"][0]["status"], 0)
        self.assertEqual(book.settings[parameters.OUTCOME_FLAG][0], 0)
        row = book.proposals[1]
        posting = book.staged[row.id]
        upgrade.start(book, row.start)
        upgrade.finish(book, row.start + upgrade.WINDOW - 1, [(2, 100)], 2)
        row = book.proposals[1]
        upgrade.due(book, row.lock)
        boundary = checkpoint_at(p, row.activation-16, book)
        for height in range(row.activation-15, row.activation):
            boundary = replace(checkpoint_at(boundary, height, book), previous=boundary)
        self.assertIsNone(upgrade.scheduled(book, row.activation-1))
        self.assertEqual(upgrade.scheduled(book, row.activation), row)
        self.assertIsNone(upgrade.scheduled(book, row.activation+1))
        selected = checked_activation(self.net, boundary, {})
        self.assertEqual((selected.transition.proposal, selected.transition.outcome, selected.column(boundary).version),
                         (row.id, 0, 7))
        self.assertEqual(selected.column(boundary).commitments, (rid, posting.parameters, posting.catalog.id,
                                                                posting.catalog.suites))

        rebuilt_book = book.copy()
        del rebuilt_book.staged[row.id]
        rebuilt = replace(boundary, book=rebuilt_book)
        detached_without_report = dict(objects)
        del detached_without_report[43, H("upgrade-spec", REPORT)]
        with self.assertRaisesRegex(Pending, "unavailable kind 43"):
            checked_activation(self.net, rebuilt, detached_without_report)
        retried = checked_activation(self.net, rebuilt, objects)
        self.assertEqual((retried.transition, retried.column(rebuilt)), (selected.transition, selected.column(boundary)))
        digest = upgrade.rejection_digest(rebuilt, row.id)
        rejected = replace(rebuilt, splits=(Rejection(row.activation, rebuilt.id, row.id, digest),))
        chosen_rejection = checked_activation(self.net, rejected, detached_without_report)
        self.assertEqual((chosen_rejection.transition.outcome, chosen_rejection.transition.rules), (3, p.rules))
        self.assertEqual(chosen_rejection.domain(rejected), p.net[:4] + digest[:4])
        self.assertNotIn(row.id, rebuilt_book.staged)
        self.assertEqual(book.staged[row.id].visits, posting.visits)

        # Run the existing state installation path without a v7 block decoder.
        posting.available(row.id, p.rules, p.book.exams.base.id)
        self.assertEqual(posting.preflight(boundary, book, row.activation), (0, 0))
        chosen = Transition(row.id, None, 0, rid, p.model.id, p.minimum)
        active, trial, _, registrations = start_block(boundary, Activation(chosen, catalog=posting.catalog,
                                                                          checked=posting))
        self.assertIsNone(trial)
        self.assertFalse(registrations or active.staged or active.proposals)
        self.assertEqual(active.settings[parameters.OUTCOME_FLAG][0], 1)
        self.assertEqual(active.exams.base.registry, self.roster)
        self.assertEqual(book.settings[parameters.OUTCOME_FLAG][0], 0)
        self.assertEqual(book.exams.base.id, self.net.pool)
        state_raw = state(None, H("upgrade-state", upgrade.proposal_state(active, rid)),
                          p.minimum, active, active.total)
        active_parent = replace(checkpoint_at(boundary, row.activation, active), rules=rid, state=state_raw,
                                previous=boundary)
        self.assertEqual(active_parent.ancestor(boundary.height).rules, p.rules)
        self.assertEqual(state_raw[-32:], H("upgrade-state", V1 + rid + b"\x00"))
        for status in (1, 3):
            failed = replace(chosen, outcome=status, rules=p.rules)
            restored, _, _, _ = start_block(boundary, Activation(failed, checked=posting))
            self.assertEqual(restored.settings, p.book.settings)
            self.assertEqual(restored.exams.base.id, self.net.pool)

        action, objects, _ = proposal(self.net, parent=active_parent, roster=self.next_roster,
                                      report=REPORT2, spec=SPEC2)
        changed = self.validate(self.net, action, objects, parent=active_parent)
        self.assertEqual(changed.catalog.registry, self.next_roster)
        self.assertEqual(changed.settings, active.settings)
        self.assertEqual(list(changed.difference()), [])
        for kwargs, error in (
                ({"roster": self.next_roster, "bridge": False, "spec": SPEC2}, "requires a bridge"),
                ({"roster": self.next_roster, "kind": 1, "spec": SPEC2}, "requires Rules"),
                ({"roster": self.next_roster, "report": REPORT, "spec": SPEC2}, "evidence pin"),
                ({"params": parameters.table(puzzle=parameters.PUZZLE), "bridge": False}, "policy mismatch")):
            action, objects, _ = proposal(self.net, parent=active_parent, **kwargs)
            with self.assertRaisesRegex(ValueError, error):
                self.validate(self.net, action, objects, parent=active_parent)

        pool = active.active_data[30, posting.catalog.id]
        entries = posting.catalog.entries[0]
        shard = V2 + u8(0) + seq(entry.family + entry.problem for entry in entries[:-1])
        shard_id = H("exam-shard", shard)
        reduced_pool = pool[:7] + u32(len(entries)-1) + seq((shard_id,)) + pool[44:]
        action, objects, _ = proposal(self.net, parent=active_parent, kind=1, bridge=False, pool=reduced_pool)
        objects[28, shard_id] = shard
        membership = self.validate(self.net, action, objects, parent=active_parent)
        self.assertEqual(membership.catalog.registry, self.roster)
        self.assertEqual(list(membership.difference()), [(entries[-1].family, (0, entries[-1].problem), None)])
        duplicate_shard = shard[:-64] + shard[-128:-64]
        duplicate_id = H("exam-shard", duplicate_shard)
        duplicate_pool = reduced_pool[:12] + duplicate_id + reduced_pool[44:]
        action, objects, _ = proposal(self.net, parent=active_parent, kind=1, bridge=False, pool=duplicate_pool)
        with self.assertRaisesRegex(ValueError, "family order"):
            self.validate(self.net, action, objects | {(28, duplicate_id): duplicate_shard}, parent=active_parent)
        for policy in (0, 1, 2):
            candidate = reduced_pool[:3] + u8(policy) + reduced_pool[4:]
            action, detached, _ = proposal(self.net, parent=active_parent, kind=1, bridge=False, pool=candidate)
            objects = detached | {(28, shard_id): shard}
            if policy == 1:
                self.assertEqual(self.validate(self.net, action, objects, parent=active_parent).catalog.id,
                                 membership.catalog.id)
            else:
                with self.assertRaisesRegex(ValueError, "pool selectors"):
                    self.validate(self.net, action, objects, parent=active_parent)

    def test_staged_caps_and_attempted_union(self):
        p = self.net.parent
        action, detached, _ = proposal(self.net, roster=self.roster)
        objects = self.tokenizer | detached
        postings = upgrade.Postings(self.net, objects, p.rules, p.book)
        checked = self.validate(self.net, action, objects, postings=postings)
        limits = checked.stage_usage
        for index, name in enumerate(("bytes", "objects", "parts")):
            for delta in (-1, 0, 1):
                caps = tuple(cap + delta if i == index else cap for i, cap in enumerate(limits))
                with self.subTest(field=name, delta=delta):
                    if delta < 0:
                        with self.assertRaisesRegex(ValueError, "proposal cap"):
                            self.validate(self.net, action, objects, caps=caps, postings=postings)
                        self.assertEqual(tuple(postings.stage.attempted.items()), checked.visits[:-1])
                    else:
                        retry = self.validate(self.net, action, objects, caps=caps, postings=postings)
                        self.assertEqual(retry.visits, checked.visits)
            for delta in (-1, 0, 1):
                caps = tuple(cap + (1 + delta if i == index else 1) for i, cap in enumerate(limits))
                postings.stage = upgrade.Stage(caps)
                postings.stage.charge((43, Z), 1)
                with self.subTest(union=name, delta=delta):
                    if delta < 0:
                        with self.assertRaisesRegex(upgrade.StageOverflow, "block cap"):
                            self.validate(self.net, action, objects, postings=postings)
                        self.assertEqual(tuple(postings.stage.attempted.items())[1:], checked.visits[:-1])
                    else:
                        self.assertEqual(self.validate(self.net, action, objects, postings=postings).visits,
                                         checked.visits)
        self.assertFalse(p.book.proposals or p.book.staged)

    def test_bridge_wire_and_direct_roots(self):
        builders = (
            (lambda raw: raw[:-1], "truncated"),
            (lambda raw: raw, None),
            (lambda raw: raw + b"\x00", "invalid encoding"),
            (lambda raw: b"\x00\x00" + raw[2:], "version"),
            (lambda raw: V2 + raw[2:], "version"),
            (lambda raw: raw[:-2] + b"\x00\x01", "conversion"),
            (lambda raw: raw[:-2] + b"\x02\x01", "conversion"),
            (lambda raw: raw[:-1] + b"\x00", "conversion"),
            (lambda raw: raw[:-1] + b"\x02", "conversion"),
        )
        for convert, error in builders:
            action, detached, _ = proposal(self.net, roster=self.roster, bridge=convert)
            objects = self.tokenizer | detached
            if error is None:
                self.assertEqual(self.validate(self.net, action, objects).profile, "active")
            else:
                with self.assertRaisesRegex(ValueError, error):
                    self.validate(self.net, action, objects)
        normal, detached, _ = proposal(self.net, roster=self.roster)
        bridge_id, = (digest for kind, digest in detached if kind == 73)
        for mutate in (lambda roots: roots - {bridge_id}, lambda roots: roots | {H("upgrade-spec", REPORT)},
                       lambda roots: (roots - {bridge_id}) | {Z}):
            action, detached, rid = proposal(self.net, roster=self.roster, roots_edit=mutate)
            objects = self.tokenizer | detached
            p = self.net.parent
            postings = upgrade.Postings(self.net, objects, p.rules, p.book)
            with self.assertRaisesRegex(ValueError, "direct roots"):
                self.validate(self.net, action, objects, postings=postings)
            self.assertEqual(list(postings.stage.attempted), [(41, rid)])
        self.assertEqual(self.validate(self.net, normal, objects).profile, "active")

    def test_capacity_wait_with_a_pinned_predecessor_reader(self):
        p = self.funded()
        action, detached, _ = proposal(self.net, parent=p, roster=self.roster)
        objects = self.tokenizer | detached
        ready, release = Event(), Event()
        reader_results = []
        prior = staging._active(self.net, p.book)

        def read_prior():
            pinned = prior[32, self.net.params]
            ready.set()
            release.wait()
            reader_results.append(parameters.decode(pinned))

        class Inputs(dict):
            unknown = True

            def get(self, key, default=None):
                if key[0] == 73 and self.unknown:
                    raise staging.StagingCapacity("local capacity unknown")
                return super().get(key, default)

        source = Inputs(objects)

        def signed_with_source():
            inputs = _StagedInputs(source)
            postings = upgrade.Postings(self.net, inputs, p.rules, p.book, prefetch=inputs.prefetch())
            return self.signed(self.net, p, action, {}, postings=postings)

        reader = Thread(target=read_prior)
        reader.start()
        try:
            self.assertTrue(ready.wait(10))
            before = p.book.committed_root()
            with self.assertRaisesRegex(staging.StagingCapacity, "capacity unknown"):
                signed_with_source()
            self.assertEqual(p.book.committed_root(), before)
            self.assertFalse(p.book.proposals or p.book.staged)
            source.unknown = False
            retried, _ = signed_with_source()
            clean, _ = self.signed(self.net, p, action, objects)
            self.assertTrue(reader.is_alive())
            self.assertEqual(retried.committed_root(), clean.committed_root())
            self.assertEqual(retried.staged.keys(), clean.staged.keys())
        finally:
            release.set()
            reader.join()
        self.assertEqual(reader_results, [p.book.settings])
