"""Conformance of checked mining grant exposure and status."""
from unittest import TestCase

from reference.py.nacre_ref.crypto import TestKey
from reference.py.nacre_ref.grants import GrantExposurePoint, grant_exposure, mining_grant_status
from reference.py.nacre_ref.ledger import Account, Ledger
from reference.py.nacre_ref.nbe import u32
from reference.py.nacre_ref.transactions import MiningClose, MiningGrantAction, Participant, Tx, settle


NET = u32(1) + u32(0)
HEIGHT = 509
LIMIT = 1_000_000


class GrantExposureConformance(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.owner = TestKey(b"a" * 32, b"b" * 32)
        cls.miner = TestKey(b"m" * 32, b"k" * 32)

    def setUp(self):
        self.book = Ledger({self.owner.account: Account(40_000_000, self.owner.rule)})

    def tx(self, nonce, action, height=HEIGHT):
        return Tx(NET, Participant(self.owner.account, nonce=nonce), (action,), 800_000, 0, height)

    def settle_block(self, book, height, *txs):
        after, summary = settle(book, [tx.signed(self.owner) for tx in txs], NET, height)
        self.assertEqual(summary["ids"], [tx.id for tx in txs])
        self.assertEqual([bill["status"] for bill in summary["bills"]], [0] * len(txs))
        return after, summary["bills"]

    def test_same_block_open_and_unlocked_close(self):
        create = self.tx(0, MiningGrantAction(self.miner.public, LIMIT))
        close = self.tx(1, MiningClose(create.id))
        opened, _ = self.settle_block(self.book, HEIGHT, create)
        after, (_, close_bill) = self.settle_block(self.book, HEIGHT, create, close)
        owner = self.owner.account
        grant = opened.mining_grant(owner)
        self.assertEqual((grant.id, grant.free, grant.locked), (create.id, LIMIT, 0))
        self.assertIsNone(self.book.mining_grant(owner))
        self.assertIsNone(after.mining_grant(owner))
        returned = after.spendable(owner) - opened.spendable(owner) + close_bill["burn"] - grant.deposit

        point = GrantExposurePoint(HEIGHT, None, returned=returned)
        for pin in (HEIGHT - 1, HEIGHT):
            with self.subTest(pin=pin):
                exposure = grant_exposure(create.id, LIMIT, HEIGHT, HEIGHT, pin, [point])
                self.assertEqual((exposure.lost, exposure.returned, exposure.rollback_risk), (0, LIMIT, 0))
                self.assertEqual((exposure.closed, exposure.pinned), (HEIGHT, pin == HEIGHT))

    def test_equal_close_heights_choose_later_creation(self):
        create_a = self.tx(0, MiningGrantAction(self.miner.public, 2 * LIMIT), HEIGHT - 1)
        parent, _ = self.settle_block(self.book, HEIGHT - 1, create_a)
        close_a = self.tx(1, MiningClose(create_a.id))
        create_b = self.tx(2, MiningGrantAction(self.miner.public, LIMIT))
        close_b = self.tx(3, MiningClose(create_b.id))
        after, _ = self.settle_block(parent, HEIGHT, close_a, create_b, close_b)
        current = after.mining_grant(self.owner.account)
        self.assertIsNone(current)

        prior = parent.mining_grant(self.owner.account).free
        a = grant_exposure(create_a.id, 2 * LIMIT, HEIGHT - 1, HEIGHT, HEIGHT - 1, [
            GrantExposurePoint(HEIGHT - 1, prior), GrantExposurePoint(HEIGHT, None, returned=prior),
        ])
        b = grant_exposure(create_b.id, LIMIT, HEIGHT, HEIGHT, HEIGHT - 1, [
            GrantExposurePoint(HEIGHT, None, returned=LIMIT),
        ])
        self.assertEqual(a.rollback_risk, 2 * LIMIT)
        status = mining_grant_status(None, current, 0, iter((a, b)))
        self.assertEqual(status.last_closed, b)

    def test_reject_collection_on_creation(self):
        with self.assertRaisesRegex(ValueError, "grant exposure loss"):
            grant_exposure(b"g" * 32, LIMIT, HEIGHT, HEIGHT, HEIGHT - 1, [
                GrantExposurePoint(HEIGHT, None, collected=1, returned=LIMIT - 1),
            ])

    def test_reject_wrong_return_on_close(self):
        for returned in (LIMIT - 1, LIMIT + 1):
            with self.subTest(returned=returned), self.assertRaisesRegex(ValueError, "grant exposure close"):
                grant_exposure(b"g" * 32, LIMIT, HEIGHT, HEIGHT, HEIGHT - 1, [
                    GrantExposurePoint(HEIGHT, None, returned=returned),
                ])
