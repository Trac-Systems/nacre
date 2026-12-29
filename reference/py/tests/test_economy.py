from unittest import TestCase

from reference.py.nacre_ref import grants, ledger, rewards as r
from reference.py.nacre_ref.nbe import H, V1, Z, u8, u64, u128, varint
from reference.py.nacre_ref.scorer import rn


class MonetaryVectors(TestCase):
    def test_reward_table(self):
        wire = r.table()
        assert wire[:3] == bytes.fromhex("020002")
        assert len(wire) == 54118 and wire[107:109] == varint(3358) == bytes.fromhex("9e1a")
        assert wire[83:107] == u128(25000000) + u64(8)
        assert wire[-281] == 7
        assert H("reward-table", wire).hex() == "69932cb070cb8ddf4b0138e7d831b7dcb4931f97e6451eff7691da60ec65873a"
        expected = [
            (1, 385802, 300385802), (12960, 5000000000, 36290499993600),
            (14977, 4966839386, 46980566832986), (52560, 4406178967, 234387701559024),
            (841537, 324599784, 1706096815870632), (1051200, 349764749, 1839673175939808),
            (5256000, 1146014682, 6025535155148928)]
        assert list(r.history(r.CHECKS)) == expected
        assert wire[-280:] == b"".join(u64(h) + u128(rate) + u128(supply) for h, rate, supply in expected)
        assert list(r.history([2])) == [(2, 771604, 601157406)]
        assert r.reward(0, 0) == (0, 0, False)
        assert r.reward(14976, 0)[0] == r.reward(12961, 0)[0] == r.PEAK
        assert r.rates()[410:412] == (326675031, 324508482)
        for e, opening, tail_rate in [(410, 1704833089408352, 324359415), (411, 1706096466270848, 324599784)]:
            h = r.RAMP + 1 + e * r.EPOCH
            assert next(r.history([h - 1]))[2] + 11 * r.BLOCK_PAY == opening
            assert opening // 5256000 == tail_rate
            assert r.reward(h, opening)[2] == (e == 411)
        # Equality cannot start the tail. A later burn cannot clear its sticky flag.
        assert r.reward(12961, r.PEAK * 5256000)[2] is False
        assert r.reward(12961, 0, 0, True) == (0, 0, True)
        assert r.reward(12962, 0, 5256000, True) == (1, 5256000, True)
        exhausted = r.RAMP + 1 + 3357 * r.EPOCH
        assert r.reward(exhausted, 5255999) == (0, 5255999, False)
        assert r.reward(exhausted + r.EPOCH, 5256000) == (1, 5256000, True)

    def test_long_reward_replay(self):
        """Replay all 5,256,000 payments without the epoch shortcut in history()."""
        supply = opening = 0
        tail = False
        checks = iter(r.CHECKS)
        checkpoint = next(checks)
        observed = []
        for ordinal in range(1, 5256001):
            supply += 11 * r.BLOCK_PAY
            gross, opening, tail = r.reward(ordinal, supply, opening, tail)
            supply += r.BLOCK_PAY + gross
            if ordinal == checkpoint:
                observed.append((ordinal, gross, supply))
                checkpoint = next(checks, None)
        assert observed == list(r.history(r.CHECKS))
        assert supply == 6025535155148928 and tail

    def test_years(self):
        annual = {h // r.YEAR: (rate, supply) for h, rate, supply in r.history(range(r.YEAR, 101 * r.YEAR, r.YEAR))}
        for year, last, supply, gross in [
            (1, 4406178967, 234387701559024, None), (2, 3706167524, 462568206890400, 9735),
            (4, 2622109792, 822824863439424, 2526), (10, 922440713, 1430090221691040, 505),
            (20, 349764749, 1839673175939808, 188), (50, 577328555, 3034691285723808, 153),
            (100, 1146014682, 6025535155148928, 127)]:
            assert annual[year] == (last, supply)
            if year > 1:
                opening = annual[year - 1][1]
                assert rn((supply - opening) * 10000, opening) == gross

    def test_remainders(self):
        assert r.apportion(5, [1, 1, 1])["pay"] == [2, 2, 1]
        assert r.apportion(5, [1, 1, 2])["pay"] == [1, 1, 3]
        assert r.apportion(5, [1, 1, 1, 1])["pay"] == [2, 1, 1, 1]
        assert r.block_awards(385802, 0) == (25048225, 337577, 25385802)
        assert r.block_awards(7, 11) == (25000011, 7, 25000007)
        assert r.block_awards(8, 11) == (25000012, 7, 25000008)
        for gross, tips in ((2**128 - 1, 0), (0, 2**128 - 1)):
            with self.assertRaisesRegex(ValueError, "award overflow"):
                r.block_awards(gross, tips)
        assert r.apportion(1, [1, 2])["pay"] == [0, 1]
        split = r.apportion(337577, [6000, 18000])
        assert split["floors"] == [84394, 253182] and split["pay"] == [84394, 253183]
        split = r.apportion(337577, [9600, 8000])
        assert split["floors"] == [184132, 153444] and split["pay"] == [184133, 153444]
        assert split["remainders"] == [16000, 1600] and split["total_gain"] == 17600
        assert sum(r.apportion(2**128 - 1, [1, 2**64 - 2])["pay"]) == 2**128 - 1

    def test_fees_and_reorg(self):
        assert [r.next_rate(80, u) for u in (0, r.TARGET, 2 * r.TARGET)] == [70, 80, 90]
        assert r.next_rate(1, 0) == 1
        assert [r.commitment_fee(101, j, 1) for j in range(4)] == [1100] * 3 + [0]
        assert r.commitment_fee(100, 0, 1) == 0
        assert r.commitment_fee(101, 0, 0, True) == 101000
        supply = next(r.history([12960]))[2]
        gross, opening, _ = r.reward(12961, supply)
        producer, _, mint = r.block_awards(gross, 11)
        a = r.closing_supply(supply, 8192 + r.commitment_fee(12961, 0, 1), mint)
        b = r.closing_supply(supply, 8192, r.block_awards(0, 11)[2])
        assert opening == supply and a == supply - 9292 + 5025000000 and producer == 650000011
        assert r.reward(12961, b)[1] == b == supply - 8192 + 25000000
        # 15 §3 uses a separate provider stake with a floored reporter transfer.
        stake = 100000000001
        assert (stake // 2, stake - stake // 2) == (50000000000, 50000000001)

    def test_registration_fee_for_large_structural_declarations(self):
        assert r.commitment_fee(200, 0, 2678) == 268800
        assert r.commitment_fee(200, 0, 2678, 2) == 368800
        assert r.commitment_fee(200, 3, 2678, 2) == 0

    def test_five_author_settlement_matches_rust_ledger_bytes(self):
        from reference.py.nacre_ref.crypto import TestKey

        producer = b"\x77" * 32
        master = TestKey(b"\x01" * 32, b"\x02" * 32)
        miner = TestKey(b"\x03" * 32, b"\x04" * 32)
        account = ledger.Account(20000000000, master.rule)
        # Deposit rate 1 at B = 1, as the Rust grant uses.
        account, grant = grants.open_grant(producer, b"\x2a" * 32, account, miner.public, 13000000000, 1)
        book = ledger.Ledger({producer: account})
        book.save_mining_grant(producer, grant)
        gross, _, _ = r.issuance(12958, True, book.total)
        assert gross == 4999614197
        reserved, (event,) = grants.reserve_lock(grant, grants.required_bond(gross, 0), 20000, ())
        assert (event.due, event.amount) == (20025, 10049228394)
        book.reserve_mining_bond(reserved, event)
        accepted = [(u8(i) * 32, u8(0x77 + i) * 32, 6000, None) for i in range(5)]
        book.post(20000, Z, accepted)
        mint, payout = book.award_block(20000, producer, gross, 0, accepted)
        assert mint == 5024614197 and book.total == 25024614197
        assert payout["pay"] == [874932485] * 3 + [874932484] * 2
        assert book.committed_root().hex() == "b70d181b08c13dd2de321bcdb1494bbcf0528e0283c0c7b3c8f3dfa680372d8d"

    def test_one_author_maturity(self):
        author = bytes(range(32))
        producer = bytes(reversed(range(32)))
        book = ledger.Ledger()
        supply = i = 0
        for h in range(1, 127):
            book.begin(h, None)
            success = h in (9, 26)
            gross, opening, tail = r.issuance(i, success, supply)
            assert not opening and not tail
            assert gross == {9: 385802, 26: 771604}.get(h, 0)
            i += int(success)
            edits = [(u8(h)*32, author, 17180, None)] if success else []
            book.post(h, Z, edits)
            mint, _ = book.award_block(h, producer, gross, 0, edits)
            supply = r.closing_supply(supply, 0, mint)
            assert book.total == supply
            assert book.spendable(author) == (0 if h < 109 else 337577 if h < 126 else 1012731)
            assert book.spendable(producer) == (max(0, h - 100) * 25000000
                                               + (48225 if h >= 109 else 0) + (96450 if h >= 126 else 0))
            if h in (9, 26):
                assert supply == {9: 225385802, 26: 651157406}[h]
        assert len(book.due) == 100 and len(book.values) == 328
        assert r.issuance(12960, False, 7, 8, True) == (0, 8, True)
        with self.assertRaises(ValueError):
            r.closing_supply(1, 2, 8)
        with self.assertRaisesRegex(ValueError, "supply overflow"):
            r.closing_supply(2**128 - 1, 0, 1)

    def test_score_return_rollback(self):
        from reference.py.nacre_ref.crypto import TestKey

        owner = TestKey(b"a" * 32, b"b" * 32)
        miner = TestKey(b"c" * 32, b"d" * 32)
        account = ledger.Account(5000000, owner.rule)
        funded, grant = grants.open_grant(owner.account, b"g" * 32, account, miner.public, 1000000, 1000)
        common = ledger.Ledger({owner.account: funded})
        common.save_mining_grant(owner.account, grant)
        common.award(434 + r.MATURITY, owner.account, 17)
        backed = common.copy()
        locked, (event,) = grants.reserve_lock(grant, 1000000, 509, ())
        backed.reserve_mining_bond(locked, event)
        backed.award_block(509, owner.account, 0, 0, [])
        assert event.due == 534
        assert backed.values[17, u64(609) + owner.account] == V1 + u128(r.BLOCK_PAY)
        backed.begin(516, None)
        assert backed.mining_grant(owner.account).locked == 1000000
        parent = backed.copy()
        backed.begin(534, None)
        assert backed.spendable(owner.account) == funded.balance + 17
        assert backed.mining_grant(owner.account) == grant and not backed.mining_due
        assert (17, u64(534) + owner.account) not in backed.values
        backed.begin(534, None)
        assert backed.spendable(owner.account) == funded.balance + 17
        assert parent.total == backed.total == common.total + r.BLOCK_PAY
        assert parent.mining_events(owner.account) == (event,)
        assert parent.values[17, u64(534) + owner.account] == V1 + u128(17)
        assert parent.spendable(owner.account) == common.spendable(owner.account) == funded.balance

    def test_payment_burn_receipt_and_maturity_rollback(self):
        from reference.py.nacre_ref.consensus import NET
        from reference.py.nacre_ref.crypto import TestKey
        from reference.py.nacre_ref.transactions import Participant, Tx, settle

        sender, recipient = (TestKey(u8(i) * 32, u8(i + 1) * 32) for i in (1, 3))
        common = ledger.Ledger({sender.account: ledger.Account(1000000, sender.rule),
                                recipient.account: ledger.Account(2000000, recipient.rule)})
        producer = b"p" * 32
        for limit, amount, status, units in ((400000, 100000, 0, 346128),
                                             (400000, 1000000, 1, 59024),
                                             (346127, 100000, 2, 346127)):
            tx = Tx(NET, Participant(sender.account), ((recipient.account, amount),), limit, 11, 1)
            book, result = settle(common, [tx.signed(sender)], NET, 1)
            # Each bill burns ceil(units / 1000000) = 1 at B = 1.
            assert result["burn"] == 1 and result["tips"] == 11
            assert result["receipts"] == [V1 + tx.id + u8(status) + (b"\1\0\0" if status else b"\0")
                                          + u64(units) + u128(1) + u128(11) + b"\0"]
            assert book.accounts[sender.account].lanes[0] == 1
            assert book.spendable(recipient.account) == 2000000 + (amount if not status else 0)
            assert book.spendable(producer) == 0
            mint, payout = book.award_block(1, producer, 0, result["tips"], [])
            supply = r.closing_supply(common.total, result["burn"], mint)
            assert payout is None and book.total == supply == common.total - 1 + 25000000
            assert list(book.due.values()) == [producer]
            matured = book.copy()
            matured.begin(101, None)
            assert matured.accounts[producer] == ledger.Account(25000011)
            assert matured.total == book.total and not matured.due
            assert book.spendable(producer) == 0 and book.due
            assert common.accounts[sender.account] == ledger.Account(1000000, sender.rule)
            assert not common.due and producer not in common.accounts

    def test_author_producer_coalescing_and_dust(self):
        producer, other = b"p" * 32, b"o" * 32
        book = ledger.Ledger()
        accepted = [(b"a" * 32, producer, 2, None), (b"b" * 32, other, 1, None)]
        book.post(9, Z, accepted)
        mint, payout = book.award_block(9, producer, 1, 0, accepted)
        assert mint == book.total == 25000001 and payout["pay"] == [1, 0]
        assert len(book.due) == 1 and (22, accepted[1][0]) in book.values
        assert book.values[17, u64(109) + producer] == V1 + u128(25000001)
        book.begin(109, None)
        assert book.accounts == {producer: ledger.Account(25000001)}

        book = ledger.Ledger()
        book.award(109, other, 2**128 - 1)
        before = book.leaves
        with self.assertRaises(ValueError):
            book.award_block(9, producer, 7, 0, accepted)
        assert book.leaves == before and list(book.due.values()) == [other]

    def test_false_award_exposure(self):
        assert grants.required_bond(0, 0) == 50000000
        assert grants.required_bond(r.PEAK, 0) == 10050000000
        assert r.forfeiture(10050000000) == (2512500000, 7537500000)
        assert r.forfeiture(0) == (0, 0)
        for gross in (0, 1, r.PEAK, 2 * r.PEAK):
            exposure = r.BLOCK_PAY + gross + 1000000 + 11
            required = 2 * exposure
            locked = grants.required_bond(gross, 1000011)
            share, burned = r.forfeiture(locked)
            assert share + burned == locked == required and 0 < share == locked // 4
            assert burned > exposure
        with self.assertRaises(ValueError):
            grants.required_bond(0, 2**128 - 1)

    def test_coalesced_due_event(self):
        account = bytes(range(32))
        entries = {}
        for amount in (11, 42):
            for space, key, value in ledger.schedule_credit(entries, 105, account, amount):
                entries[ledger.state_key(space, key)] = value
        assert len(entries) == 2
        subject = ledger.state_key(17, u64(105) + account)
        event = ledger.state_key(21, u64(105) + u8(17) + subject)
        assert entries[subject] == V1 + u128(53)
        assert entries[event] == V1 + u8(0) + u128(53) + account
        assert ledger.mature(entries, 105, account, None)[1] == ledger.Account(53)
        with self.assertRaises(ValueError):
            ledger.schedule_credit({subject: entries[subject]}, 105, account, 1)
