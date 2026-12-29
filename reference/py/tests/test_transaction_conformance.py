"""Signed transaction conformance at explicit active settings."""
from dataclasses import replace
from functools import cache
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest import TestCase

from reference.py.nacre_ref import bounties, market, parameters, payments, upgrade
from reference.py.nacre_ref.authority import ChangeAuthority
from reference.py.nacre_ref.consensus import Bounty, Pending, Session
from reference.py.nacre_ref.crypto import TestKey
from reference.py.nacre_ref.fees import DEPOSIT_WORK, WORK_DIVISOR
from reference.py.nacre_ref.ledger import Account, Ledger
from reference.py.nacre_ref.model import Model, PINS
from reference.py.nacre_ref.nbe import H, V1, Z, blob, option, root, seq, string, u8, u16, u32, u64, u128
from reference.py.nacre_ref.scorer import Work
from reference.py.nacre_ref.transactions import ExamSeal, MiningClose, MiningGrantAction, Participant, Tx, settle
from reference.py.tests.checkpoints import advance, funded, network

NET = u32(1) + u32(0)
A, B, C = (TestKey(bytes([i])*32, bytes([i+1])*32) for i in (1, 3, 5))


def book_at(*, header=65536):
    book = Ledger({key.account: Account(40_000_000, key.rule) for key in (A, B, C)})
    book.settings = parameters.defaults().copy()
    k = 6, "HeaderBytes"
    book.settings[k] = (header, *book.settings[k][1:])
    return book


def rate_base(rate):
    """The parent rate B whose first-use deposit is `rate` per byte: ceil(64 B / 1000000) = rate."""
    return rate * WORK_DIVISOR // DEPOSIT_WORK


def execute(book, action, height=2, *, key=A, sender=None, sponsor=None, limit=800_000, base=1, **context):
    sender = sender or Participant(key.account, nonce=book.accounts[key.account].lanes[0])
    tx = Tx(NET, sender, (action,), limit, 0, height, sponsor=Participant(sponsor.account) if sponsor else None,
            max_base=base)
    after, result = settle(book, [tx.signed(key, sponsor)], NET, height, base, **context)
    return after, result["bills"][0], tx


def object_id(tx, space):
    return H("object-id", tx.id+u16(0)+u32(0)+u8(space))


def proposal(parent, *, title="test", table=None, pool=None, guards=None, document=b"transaction conformance",
             artifact=None, start=6049, timeout=8065):
    raw = next(bytes.fromhex(r["nbe"]) for r in network().trace["objects"] if r["type"] == "RuleSet")
    spec = H("upgrade-spec", document)
    definition = V1+parent.rules+spec+raw[66:]
    objects = {(43, spec): document}
    if table is not None:
        tid = H("parameters", table)
        definition = definition[:98]+tid+definition[130:]
        objects[32, tid] = table
    if pool is not None:
        definition = definition[:194]+pool+definition[226:]
    if guards is not None:
        definition = definition[:226]+guards+definition[258:]
    successor = H("rules", definition)
    objects[41, successor] = definition
    roots = {successor, *(definition[i:i+32] for i in range(34, 290, 32))}
    if artifact:
        roots.add(artifact)
    action = upgrade.Propose(V1+u8(2 if artifact else 0)+string(title)+spec+parent.rules+successor
                             +option(artifact)+seq(sorted(roots))+u8(1)+u64(start)+u64(timeout)+u32(1))
    return action, objects


@cache
def tokenizer_objects():
    directory = parameters.SPEC.parent/".local"/"inputs"/"tokenizer"
    if not directory.is_dir():
        directory = Path(sys.prefix).parent/".local"/"inputs"/"tokenizer"
    return {(35, bytes.fromhex(digest)): (directory/name).read_bytes()
            for (_, digest), name in zip(PINS, ("tokenizer.json", "tokenizer_config.json", "chat_template.jinja"),
                                         strict=True)}


class TransactionConformance(TestCase):
    def pins(self):
        try:
            return tokenizer_objects()
        except FileNotFoundError:
            self.skipTest("local pinned tokenizer absent")

    def test_scoped_bounty_reveal_and_refund(self):
        book = book_at()
        test = bounties.BountyReveal(Z, (((0,)*129, 1),))
        book, bill, tx = execute(book, bounties.BountyOpen(400_000, H("bounty-test", test.test()), 100, 1, 20, 21))
        self.assertEqual(bill["status"], 0)
        bounty = object_id(tx, 7)
        book.install_session(C.account, Session(B.public, 0, 30, (1 << 23) | (1 << 24),
                                                 1_000_000, recipients=(A.account,)), 3)
        sender = Participant(C.account, session=0)
        revealed, bill, _ = execute(book, replace(test, key=bounty), 21, key=B, sender=sender)
        self.assertEqual(bill["status"], 0)
        self.assertEqual(revealed.bounties[bounty].gains, ())
        settled, bill, _ = execute(book, bounties.BountySettle(bounty), 22, key=B, sender=sender)
        self.assertEqual(bill["status"], 0)
        self.assertEqual(settled.spendable(A.account)-book.spendable(A.account),
                         400_000+int.from_bytes(book.values[7, bounty][50:66], "little"))
        self.assertNotIn((7, bounty), settled.values)
        self.assertEqual(settled.values[24, bounty], V1+u64(22)+u8(0)+seq([])+u128(400_000))

    def test_scoped_allowance_precedes_write_exhaustion(self):
        book = book_at()
        idx = book.install_session(A.account, Session(C.public, 0, 10, 1, 1, lane=3,
                                                       recipients=(B.account,)), 1)
        # At B = 1,000,000 one work costs one unit, so the unused 6,224 work returns 6,224.
        after, bill, _ = execute(book, (B.account, 2), key=C, sender=Participant(A.account, lane=3, session=0),
                                 sponsor=B, limit=120_000, base=WORK_DIVISOR)
        self.assertEqual((bill["status"], bill["units"], bill["returned"]), (1, 113_776, 6_224))
        self.assertEqual(after.sessions[idx], book.sessions[idx])
        self.assertEqual(after.spendable(A.account), book.spendable(A.account))

    def test_new_balance_uses_active_rate_before_deposit_return(self):
        old, new = rate_base(1000), rate_base(2000)
        book, _, tx = execute(book_at(), payments.Payment(32, b"\0\2"+option(u128(100))+option(A.account)+Z),
                              base=old)
        asset = object_id(tx, 10)
        book, _, _ = execute(book, payments.Payment(33, asset+A.account+u128(1)+option(None)), 3, base=old)
        payment = payments.Payment(0, B.account+asset+u128(1))
        rich, bill, _ = execute(book, payment, 4, base=new)
        self.assertEqual(bill["status"], 0)
        self.assertEqual(rich.values[2, B.account+asset][34:66], u128(2000)+u128(228_000))
        # The 25,000,000 reserve plus the 114,000 the stored leaf returns, short of 228,000.
        book.accounts[A.account] = replace(book.accounts[A.account], balance=25_114_000)
        poor, bill, _ = execute(book, payment, 4, base=new)
        self.assertEqual(bill["status"], 1)
        self.assertEqual(poor.values, book.values)

    def test_post_grace_name_needs_active_gross_funding(self):
        action = payments.Payment(28, string("abcdef")+u8(1))
        old, _, _ = execute(book_at(), action, base=rate_base(1000))
        old.accounts[A.account] = replace(old.accounts[A.account], balance=25_000_000+1_000_000+177_000)
        after, bill, _ = execute(old, action, 2+payments.YEAR+payments.GRACE, base=rate_base(2000))
        self.assertEqual(bill["status"], 1)
        self.assertEqual(after.values, old.values)

    def test_zero_nested_tab_network_is_inclusion_error(self):
        book = book_at()
        tab = Z
        book.tabs[tab] = market.Tab(B.account, A.account, 400_000, 10, A.public)
        for network_id in (0, 2):
            core = V1+u32(network_id)+u32(0)+tab+u64(1)+u128(1)
            action = market.MarketAction(38, core+blob(A.witness(NET, "tab-total", core)))
            if network_id == 0:
                with self.assertRaises(ValueError):
                    execute(book, action)
            else:
                self.assertEqual(execute(book, action)[1]["status"], 1)

    def test_authority_rotation_uses_training_caps(self):
        keys = sorted(TestKey(bytes([i])*48, bytes([i+1])*32).public for i in (1, 3, 5))
        rule = u8(1)+u16(3)+seq(key+u16(1) for key in keys)
        self.assertEqual(len(rule), 205)
        book = book_at(header=16384)
        after, bill, _ = execute(book, ChangeAuthority(2, rule))
        self.assertEqual(bill["status"], 0)
        self.assertEqual(after.accounts[A.account].epoch, 1)
        for name in ("AuthorityBytes", "RevealBytes"):
            with self.subTest(cap=name):
                restricted = book.copy()
                restricted.settings = book.settings.copy()
                k = (6, name)
                restricted.settings[k] = (16_384, *book.settings[k][1:])
                after, bill, _ = execute(restricted, ChangeAuthority(2, rule))
                self.assertEqual(bill["status"], 1)
                self.assertEqual(after.accounts[A.account].epoch, 0)

    def test_first_authority_locks_and_session_use_active_rate(self):
        base = rate_base(2000)
        book = book_at()
        keys = sorted(key.public for key in (A, B, C))
        rule = u8(1)+u16(3)+seq(key+u16(1) for key in keys)
        # The 25,000,000 reserve plus 4,000,000 covers 3979 bytes at 1000 per byte, not at 2000.
        book.accounts[A.account] = replace(book.accounts[A.account], balance=29_000_000)
        action = ChangeAuthority(2, rule)
        self.assertEqual(execute(book, action, base=base)[1]["status"], 1)
        self.assertEqual(len(rule), 5965)

        book = book_at()
        grant = ChangeAuthority(3, C.public+option(None)+u64(10)+seq([])+option(None)+u64(1)+u16(0)+seq([]))
        after, bill, _ = execute(book, grant, base=base)
        self.assertEqual(bill["status"], 0)
        self.assertEqual(after.session_rates[A.account, 0][0], 2000)

        # A compact exempt Recovery can use the same compact key for both paths.
        slh = TestKey(b"x"*48, b"y"*32)
        recovery = u8(2)+slh.rule+slh.rule+u32(1)
        book.accounts[A.account] = Account(40_000_000, recovery)
        sender = Participant(A.account, recovery=True)
        after, bill, _ = execute(book, ChangeAuthority(5, A.rule), key=slh, sender=sender, base=base)
        self.assertEqual(bill["status"], 0)
        self.assertEqual(after.accounts[A.account].pending_deposit, 1994*2000)

    def test_seal_uses_exam_deposit_from_active_table(self):
        p = funded()
        book = p.book.copy()
        book.settings = book.settings.copy()
        k = (8, "ExamDeposit")
        book.settings[k] = (2_000_000, *book.settings[k][1:])
        key = network().keys["author-a"]
        after, bill, tx = execute(book, ExamSeal(book.exams.base.id, 0, Z, 18_000_000), key=key)
        self.assertEqual(bill["status"], 0)
        self.assertEqual(after.exams.pending[tx.id].length, 16_000)

    def test_bounty_tag_encodes_a_position_above_the_old_edit_count(self):
        p = network().parent
        book = p.book.copy()
        model = p.model
        ceiling = 2*Work(model).bounty_reserve()
        terms = bounties.BountyOpen(400_000, Z, ceiling, 1, 4, 5)
        contract = bounties.Contract(A.account, terms, Bounty(Z, 4, ceiling))
        book.accounts[A.account] = Account(40_000_000, A.rule)
        contract.save(book, initial=True)
        contract.tag(book, 3, 4, (Z, A.account, 1, Z), SimpleNamespace(before=model, after=model),
                     p.rules, 10*ceiling)
        self.assertEqual(book.bounties[Z].reservation.tags[0][0][8:16], u64(4))

    def test_empty_proposal_title(self):
        p = funded(amount=50_000_000_000)
        action, objects = proposal(p, title="")
        after, bill, _ = execute(p.book, action, 3000, key=network().keys["author-a"], parent=p,
                                 postings=upgrade.Postings(network(), objects | self.pins()))
        self.assertEqual(bill["status"], 0)
        row = after.proposals[1]
        self.assertEqual(row.status, 0)
        self.assertEqual(after.values[15, row.id][-16:], u128(upgrade.PRINCIPAL))

    def test_proposal_storage_refund_occurs_after_transactions(self):
        p = network().parent
        book = book_at()
        book.accounts[A.account] = Account(50_000_000_000, A.rule)
        action, _ = proposal(p, timeout=10081)
        upgrade.install(book, A.account, 3000, p.rules, action.proposal)
        upgrade.start(book, 6049)
        upgrade.finish(book, 8064, [(2, 1), (0, 9)], 2)
        book.begin(8065, None)
        pid = book.proposals[1].id
        stored = book.values[15, pid]
        self.assertEqual(stored[-16:], u128(0))
        deposit = int.from_bytes(stored[50:66], "little")
        funds, remaining = book.spendable(A.account), 2000000
        units = 346_128
        after, bill, _ = execute(book, (B.account, funds-remaining-units), 10080, limit=400_000)
        self.assertEqual((bill["status"], bill["units"]), (0, units))
        self.assertEqual(after.spendable(A.account), remaining)
        upgrade.finish(after, 10080, [], 0)
        self.assertEqual(after.spendable(A.account), remaining+deposit)
        self.assertEqual(after.upgrade_receipts[pid][-1], 1)
        self.assertNotIn((15, pid), after.values)

    def test_mining_grant_open_uses_effective_rate_and_close_refunds_stored_deposit(self):
        book = book_at()
        deposit, principal, limit = 4344000, 1000000, 400000
        # At 2000 per byte B is 31,250,000: the reserve is 12,500,000 and the
        # 89,760 and 372,320 work bills are 2,805,000 and 11,635,000.
        base, reserve = rate_base(2000), 12_500_000
        miner = TestKey(b"m" * 32, b"k" * 32)
        action = MiningGrantAction(miner.public, principal)
        exact = deposit + principal + reserve
        book.accounts[A.account] = replace(book.accounts[A.account], balance=exact - 1)
        short, bill, _ = execute(book, action, 10082, limit=limit, base=base)
        self.assertEqual((bill["status"], bill["units"], bill["burn"]), (1, 89760, 2_805_000))
        self.assertIsNone(short.mining_grant(A.account))
        self.assertEqual(short.total, book.total - 2_805_000)

        book.accounts[A.account] = replace(book.accounts[A.account], balance=exact)
        opened, bill, tx = execute(book, action, 10082, limit=limit, base=base)
        self.assertEqual((bill["status"], bill["units"], bill["burn"]), (0, 372320, 11_635_000))
        grant = opened.mining_grant(A.account)
        self.assertEqual((grant.rate, grant.deposit, grant.free), (2000, deposit, principal))
        self.assertEqual(opened.spendable(A.account), reserve - 11_635_000)
        self.assertEqual(opened.accounts[A.account].locked, deposit)
        self.assertEqual(opened.total, book.total - 11_635_000)

        # At 3000 per byte B is 46,875,000: the reserve is 18,750,000 and the
        # 340,816 work bill is 15,975,750. Close returns the deposit stored at 2000.
        later, close_reserve = rate_base(3000), 18_750_000
        # A separate incoming transfer provides the fee reserve for close.
        opened.debit(B.account, close_reserve)
        opened.credit(A.account, close_reserve)
        closed, bill, _ = execute(opened, MiningClose(tx.id), 10083, limit=limit, base=later)
        self.assertEqual((bill["status"], bill["units"], bill["burn"]), (0, 340816, 15_975_750))
        self.assertIsNone(closed.mining_grant(A.account))
        self.assertEqual(closed.accounts[A.account].locked, 0)
        self.assertEqual(closed.spendable(A.account), exact + close_reserve - 11_635_000 - 15_975_750)
        self.assertEqual(closed.total, opened.total - 15_975_750)

    def test_invalid_staged_object_stops_before_missing_dependency(self):
        p = funded(amount=50_000_000_000)
        for case, kind in (({"guards": b"g"*32}, 29), ({"table": V1+seq([])}, 43)):
            with self.subTest(kind=kind):
                action, objects = proposal(p, **case)
                objects = {k: v for k, v in objects.items() if k[0] != kind}
                postings = upgrade.Postings(network(), objects)
                after, bill, _ = execute(p.book, action, 3000, key=network().keys["author-a"], parent=p,
                                         postings=postings)
                self.assertEqual(bill["status"], 1)
                self.assertFalse(after.proposals)
                expected_last = 41 if kind == 29 else 32
                self.assertEqual(next(reversed(postings.stage.attempted))[0], expected_last)
                self.assertNotIn(kind, (k for k, _ in postings.stage.attempted))

        invalid = V1 + b"x"*32 + Z*4 + u64(1) + u64(1) + u8(0)
        mid = H("migration", invalid)
        action, objects = proposal(p, artifact=mid)
        postings = upgrade.Postings(network(), objects | {(45, mid): invalid})
        _, bill, _ = execute(p.book, action, 3000, key=network().keys["author-a"], parent=p, postings=postings)
        self.assertEqual(bill["status"], 1)
        self.assertEqual(next(reversed(postings.stage.attempted)), (45, mid))
        self.assertNotIn((17, Z), postings.stage.attempted)

    def test_complete_oversized_spec_is_charged_at_its_visit(self):
        p = funded(amount=50_000_000_000)
        document = b"x" * 1_048_577
        action, objects = proposal(p, document=document)
        postings = upgrade.Postings(network(), objects)
        _, bill, _ = execute(p.book, action, 3000, key=network().keys["author-a"], parent=p, postings=postings)
        self.assertEqual(bill["status"], 1)
        key = 43, H("upgrade-spec", document)
        self.assertEqual(next(reversed(postings.stage.attempted)), key)
        self.assertEqual(postings.stage.attempted[key], len(document))

    def test_complete_oversized_suites_is_charged_before_missing_pool(self):
        from reference.py.nacre_ref.replay import _StagedInputs

        p = funded(amount=50_000_000_000)
        for size in (1_048_577, 2_097_152, 2_097_153, 5 * 1_048_576 + 1):
            with self.subTest(size=size):
                suites = b"x" * size
                guards = H("exam-suites", suites)
                pool = b"p" * 32
                action, objects = proposal(p, pool=pool, guards=guards)
                author = network().keys["author-a"]
                wrong = upgrade.Postings(network(), _StagedInputs(objects | {(29, guards): b"y" * size}))
                with self.assertRaises(Pending):
                    execute(p.book, action, 3000, key=author, parent=p, postings=wrong)
                self.assertNotIn((29, guards), wrong.stage.attempted)

                postings = upgrade.Postings(network(), _StagedInputs(objects | {(29, guards): suites}))
                _, bill, _ = execute(p.book, action, 3000, key=author, parent=p, postings=postings)
                self.assertEqual(bill["status"], 1)
                self.assertEqual(list(postings.stage.attempted.items())[-1], ((29, guards), size))
                self.assertNotIn((30, pool), postings.stage.attempted)

    def test_failed_proposal_window_leaves_reads_for_later_posting(self):
        from reference.py.nacre_ref.replay import _StagedInputs

        p = funded(amount=50_000_000_000)
        height = 3000
        invalid, earlier = proposal(p, start=4033, timeout=6049, document=b"early")
        valid, later = proposal(p, document=b"later")
        book = p.book
        author = network().keys["author-a"]
        rows = [Tx(NET, Participant(author.account, nonce=nonce), (action,), 800_000, 0, height).signed(author)
                for nonce, action in enumerate((invalid, valid))]
        pins = self.pins()
        for separate_prefetch in (False, True):
            with self.subTest(separate_prefetch=separate_prefetch):
                inputs = _StagedInputs(earlier | later | pins)
                prefetch = inputs.prefetch() if separate_prefetch else None
                postings = upgrade.Postings(network(), inputs, book=book, prefetch=prefetch)
                after, result = settle(book, rows, NET, height, parent=p, postings=postings)
                self.assertEqual([bill["status"] for bill in result["bills"]], [1, 0])
                if prefetch is not None:
                    self.assertIs(prefetch.verified, inputs.verified)
                self.assertEqual(set(inputs.verified), set(later) | set(pins))
                self.assertNotIn(next(key for key in earlier if key[0] == 41), postings.stage.attempted)
                self.assertEqual(after.proposals[1].id, H("proposal", valid.proposal))

    def test_preflight_checks_next_landing_and_origin_seal_deadline(self):
        p = funded(amount=50_000_000_000)
        action, objects = proposal(p)
        book, bill, _ = execute(p.book, action, 3000, key=network().keys["author-a"], parent=p,
                                postings=upgrade.Postings(network(), objects | self.pins()))
        self.assertEqual(bill["status"], 0)
        checked = book.staged[book.proposals[1].id]
        height = 18_446_744_073_709_550_593
        seal = ExamSeal(book.exams.base.id, 0, Z, 1_001_000)
        book.exams.pending[Z] = book.exams.reserve(Z, A.account, height-1, seal)
        self.assertEqual(checked.preflight(p, book, height), (0, 0))
        maturity = 7, "Maturity"
        changed = replace(checked, settings={**checked.settings, maturity: (1010, *checked.settings[maturity][1:])})
        with self.assertRaisesRegex(ValueError, "successor deadline"):
            changed.preflight(p, book, height)

    def test_bad_migration_chunk_copy_stays_pending(self):
        p = funded(amount=50_000_000_000)
        length = 4*p.model.profile.layout[0].length(0)
        raw = u32(0x3f800000)+bytes(length-4)
        candidate = Model(p.model.profile, {(0, 0): raw})
        digest, = candidate.chunks
        transform = b"mapping zero"
        transform_id = H("migration-transform", transform)
        wrapper = V1+blob(raw)
        self.assertEqual(candidate.id.hex(), "fe1fe0cf5ee076a767373b19d926c9b90600faecdbe5af2f3cb7c9db564ebc85")
        self.assertEqual((len(candidate.manifest), len(wrapper)), (24202, 262149))
        artifact = (V1+p.rules+candidate.id+transform_id+p.rules+root([digest+u32(length)])
                    +u64(len(candidate.manifest)+len(wrapper))+u64(2)+u8(0))
        mid = H("migration", artifact)
        action, objects = proposal(p, artifact=mid)
        objects.update({(45, mid): artifact, (46, transform_id): transform, (17, candidate.id): candidate.manifest})
        objects.update(self.pins())
        key = 16, digest
        postings = upgrade.Postings(network(), objects | {key: V1+u8(4)+b"x"})
        with self.assertRaises(Pending):
            execute(p.book, action, 3000, parent=p, postings=postings)
        self.assertNotIn(key, postings.stage.attempted)
        postings = upgrade.Postings(network(), objects | {key: wrapper})
        after, bill, _ = execute(p.book, action, 3000, parent=p, postings=postings)
        self.assertEqual(bill["status"], 0)
        self.assertEqual(postings.stage.attempted[key], len(wrapper))
        self.assertEqual(after.staged[after.proposals[1].id].candidate.id, candidate.id)

    def test_proposal_preserves_protected_market_job(self):
        p = funded(amount=500_000_000_000, height=99)
        book, bill, tx = execute(p.book, market.MarketAction(25, u8(1)+u128(market.BOND)+u64(2)), 97)
        self.assertEqual(bill["status"], 0)
        service_key = TestKey(b"x"*32, b"y"*32)
        peer = TestKey(b"z"*32, b"w"*32).public[-32:]
        kem = b"\x09"+bytes(1183)+b"\x11"*32
        enrollment = market.MarketAction(51, peer+kem+blob(service_key.public)+object_id(tx, 8))
        book, bill, _ = execute(book, enrollment, 98)
        self.assertEqual(bill["status"], 0)
        tab = market.MarketAction(36, A.account+u128(500_000)+u64(110)+blob(B.public))
        book, bill, _ = execute(book, tab, 99, key=B)
        self.assertEqual(bill["status"], 0)
        action, objects = proposal(p, start=4033, timeout=6049)
        objects.update(self.pins())
        parent = replace(p, book=book)
        work = Work(p.model)
        self.assertEqual(max(market.historical_jobs(parent, book, 100)), work.cold+work.prefix(32767))
        settings = dict(book.settings)
        for key, value in [((7, "FeeTarget"), 1024), ((7, "FeeLimit"), 2048)]:
            settings[key] = (value, *settings[key][1:])
        action_low, objects_low = proposal(p, start=4033, timeout=6049,
                                           table=V1+seq(parameters.encoded_rows(settings)))
        for ancestor, status in ((p, 0), (parent, 1)):
            _, bill, _ = execute(book, action_low, 100, parent=ancestor,
                                 postings=upgrade.Postings(network(), objects_low | self.pins()))
            self.assertEqual(bill["status"], status)
        from unittest.mock import patch

        # A checked layout with no service room can post only when there is no protected claim.
        with patch("reference.py.nacre_ref.replay.parent_service", return_value=0):
            for ancestor, status in ((p, 0), (parent, 1)):
                after, bill, _ = execute(book, action, 100, parent=ancestor, postings=upgrade.Postings(network(), objects))
                self.assertEqual(bill["status"], status)
                self.assertEqual(bool(after.proposals), status == 0)
