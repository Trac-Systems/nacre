"""Edit-author lots under the founding money profile.

A quarter is paid after the review window, then six equal steps, and each
award is its own lot. The shared vector is also checked by the Rust
settlement tests."""
import json
from pathlib import Path
from unittest import TestCase

from reference.py.nacre_ref import ledger, parameters, rewards as r
from reference.py.nacre_ref.nbe import V1, Z, seq, u8, u64

VECTOR = json.loads((Path(__file__).resolve().parents[3]
                     / "crates/nacre-ledger/tests/fixtures/author-vesting.json").read_text())
SETTINGS = parameters.decode(parameters.founding_table(money=parameters.FOUNDING_MONEY), founding=True)
TERMS = r.Terms.from_settings(SETTINGS, finality=SETTINGS[6, "Finality"][0])
VECTOR_ROWS = {(row["file"], row["name"]): (row["value"], row["low"], row["high"], row["unit"])
               for row in VECTOR["money_rows"]}
# A 07 AuthorVesting row with the flag's 0..1 domain, as the shared vector lists it.
VECTOR_FLAG = (1, 0, 1, "flag")


def founding_book():
    book = ledger.Ledger(safety_terms=TERMS)
    book.settings = SETTINGS
    return book


def immature(book, who):
    return sum(int.from_bytes(book.values[17, u64(at) + who][2:18], "little")
               for (at, _), account in book.due.items() if account == who)


def lot(book, commit, kind=0):
    return book._read_safety(27, commit + u8(kind))


def pledge(book, commit):
    return book._read_safety(29, commit)


def fund(book):
    return book._read_safety(28, Z) or 0


def parts(origin, amount):
    return r.parts(int(amount), origin)


class Walk:
    """Settled blocks at the listed heights; every other height only starts,
    paying whatever is due, exactly as the next block's start would."""

    def __init__(self):
        self.book, self.supply, self.improvements, self.height = founding_book(), 0, 0, 0

    def copy(self):
        walk = Walk.__new__(Walk)
        walk.book = self.book.copy()
        walk.supply, walk.improvements, walk.height = self.supply, self.improvements, self.height
        return walk

    def start(self):
        self.height += 1
        self.supply -= self.book.begin(self.height, None)

    def skip(self):
        self.start()

    def block(self, producer, accepted=()):
        self.start()
        gross, _, _ = r.issuance(self.improvements, int(bool(accepted)), self.supply)
        self.improvements += bool(accepted)
        mint, payout = self.book.award_block(self.height, producer, gross, 0, list(accepted))
        self.supply = r.closing_supply(self.supply, 0, mint)
        return gross, payout

    def pledge(self, commit, author, landing):
        """Synthetic matured funding of a registration, counted in supply."""
        self.book.credit(author, TERMS.author_pledge)
        self.book._hold_pledge(commit, author, landing, TERMS.author_pledge)
        self.supply += TERMS.author_pledge


class AuthorLots(TestCase):
    def run_chain(self, case, *, stop=None):
        author, producer = bytes.fromhex(case["author"]), bytes.fromhex(case["producer"])
        award_height, award = case["award_height"], int(case["award"])
        commit = u8(award_height) * 32
        checkpoints = {row["height"]: row for row in case["checkpoints"]}
        schedule = parts(award_height, award)
        assert [at for at, _ in schedule] == case["dues"]
        walk = Walk()
        while walk.height < (stop or case["last"]):
            at = walk.height + 1
            carries = at <= 130 or at in case["dues"]
            before = walk.book.spendable(author)
            if not carries:
                walk.skip()
            elif at == award_height:
                gross, payout = walk.block(producer, [(commit, author, case["gain"], None)])
                assert (gross, payout) == (int(case["gross"]), [award])
                created = lot(walk.book, commit)
                assert (created.author, created.principal, created.unpaid, created.schedule()[0]) == (
                    author, award, award, schedule[0])
                # The producer's pay keeps its single unlock height; no part is a credit.
                pay = walk.book.values[17, u64(at + 100) + producer][2:18]
                assert int.from_bytes(pay, "little") == r.BLOCK_PAY + int(case["producer_cut"])
                assert max(unlock for unlock, _ in walk.book.due) == at + 100
            else:
                walk.block(producer)
            if at in case["dues"]:
                # Installments and the pledge return are paid at height start.
                index = case["dues"].index(at)
                paid = schedule[index][1] + (int(case["pledge"]) if index == 0 else 0)
                assert walk.book.spendable(author) - before == paid, at
            if at == case["pledge_registered"]:
                walk.pledge(commit, author, award_height)
            # Conservation: every held unit, locked or not, is counted once.
            assert walk.book.total == walk.supply, at
            row = checkpoints.get(at)
            if row:
                held, bond = lot(walk.book, commit), pledge(walk.book, commit)
                assert row["block"] == carries
                assert (walk.supply, walk.book.spendable(author), held.unpaid if held else 0,
                        bond.principal if bond else 0, immature(walk.book, author),
                        walk.book.spendable(producer), immature(walk.book, producer),
                        fund(walk.book)) == tuple(
                    int(row[k]) for k in ("supply", "author_spendable", "author_unpaid", "author_pledge",
                                          "author_immature", "producer_spendable", "producer_immature",
                                          "fund")), at
        return walk

    def test_vector_schedules_and_founding_rows(self):
        assert (VECTOR["review"], VECTOR["step"], VECTOR["steps"]) == (
            r.REVIEW_BLOCKS, r.VESTING_STEP, SETTINGS[7, "VestSteps"][0])
        assert (SETTINGS[7, "ReviewBlocks"][0], SETTINGS[7, "VestStep"][0]) == (r.REVIEW_BLOCKS, r.VESTING_STEP)
        # The definitions with their ranges, and the founding table binding each one.
        # The vector lists the flag with its 0..1 domain; the founding table fixes it at 1.
        defined = {parameters.VESTING_FLAG: VECTOR_FLAG}
        for (file, name), (value, unit) in parameters.FOUNDING_FIXED.items():
            if file == 7 and name != "AuthorVesting":
                defined[file, name] = (value, value, value, unit)
        for name, (low, high) in parameters.MONEY_BOUNDS.items():
            unit = "basis-points" if name.endswith("Bps") else "units"
            defined[7, name] = (parameters.FOUNDING_MONEY[name], low, high, unit)
        assert len(VECTOR_ROWS) == len(VECTOR["money_rows"]) == 10 and VECTOR_ROWS == defined
        for key, (value, _, _, unit) in VECTOR_ROWS.items():
            assert SETTINGS[key] == (value, value, value, unit)
        assert len(SETTINGS) == 193 and parameters.author_vesting(SETTINGS)
        for case in VECTOR["schedules"]:
            amount = int(case["amount"])
            schedule = parts(case["origin"], amount)
            assert schedule == [(at, int(v)) for at, v in case["parts"]]
            assert sum(v for _, v in schedule) == amount and len(schedule) == 7
        last = 2**64 - 1 - r.VESTING_END
        assert r.parts(8, last)[-1][0] == 2**64 - 1
        with self.assertRaises(ValueError):
            r.parts(8, last + 1)

    def test_each_selector_takes_exactly_its_table_shapes(self):
        def encode(settings):
            return V1 + seq(parameters.encoded_rows(settings), 8192)

        money = dict(parameters.inventory())
        for (file, name), (value, _, _, unit) in VECTOR_ROWS.items():
            money[file, name] = (value, value, value, unit)
        complete = dict(money)
        for key, (value, unit) in parameters.FOUNDING_FIXED.items():
            complete[key] = (value, value, value, unit)
        flag = {parameters.VESTING_FLAG: VECTOR_FLAG}
        fixed_flag = {parameters.VESTING_FLAG: (1, 1, 1, "flag")}
        ranged_money = {**SETTINGS, (7, "SafetyFundBps"): (100, 25, 200, "basis-points")}
        without_flag = {k: v for k, v in SETTINGS.items() if k != parameters.VESTING_FLAG}
        tables = {
            "legacy": (encode(parameters.schema(legacy=True)), 160, "legacy"),
            "prepared": (parameters.table(), 176, "plain"),
            "active": (parameters.table(active=True), 176, "plain"),
            "tiny": (parameters.table(puzzle=parameters.PUZZLE), 176, "plain"),
            "founding": (parameters.founding_table(money=parameters.FOUNDING_MONEY), 193, "founding"),
            "tiny founding": (parameters.founding_table(tiny=True, money=parameters.FOUNDING_MONEY), 193,
                              "founding"),
            # AuthorVesting exists only in the founding table: no plain or
            # legacy table carries it, with either range.
            "plain with AuthorVesting": (encode({**parameters.inventory(), **flag}), None, None),
            "plain with fixed AuthorVesting": (encode({**parameters.inventory(), **fixed_flag}), None, None),
            "active with AuthorVesting": (encode({**parameters.inventory(active=True), **flag}), None, None),
            "legacy with AuthorVesting": (encode({**parameters.schema(legacy=True), **flag}), None, None),
            # Money rows on a version 6 table, with or without the other five
            # founding rows, are not the 16 founding profile.
            "money rows only": (encode(money), None, None),
            "founding rows at version 6": (encode(complete), None, None),
            "founding without AuthorVesting": (encode(without_flag), None, None),
            "founding with ranged AuthorVesting": (encode({**SETTINGS, **flag}), None, None),
            "founding with a ranged money row": (encode(ranged_money), None, None),
        }
        selectors = {"legacy": dict(legacy=True), "plain": {}, "founding": dict(founding=True)}
        for name, (raw, count, accepted) in tables.items():
            for selector, options in selectors.items():
                with self.subTest(table=name, selector=selector):
                    if selector == accepted:
                        self.assertEqual(len(parameters.decode(raw, **options)), count)
                    else:
                        with self.assertRaises(ValueError):
                            parameters.decode(raw, **options)
        self.assertEqual(len(tables["founding"][0]), 13287)
        self.assertEqual(tables["founding"][0][:4].hex(), "0100c101")
        self.assertEqual([len(tables[name][0]) for name in ("legacy", "prepared", "plain with AuthorVesting")],
                         [10911, 12084, 12152])

    def test_plain_and_vesting_only_tables_have_no_lots(self):
        author, producer = b"a" * 32, b"p" * 32
        accepted = [(b"x" * 32, author, 1, None)]
        book = ledger.Ledger()
        book.post(9, Z, accepted)
        book.award_block(9, producer, 400, 0, accepted)
        assert immature(book, author) == 350 and {at for at, _ in book.due} == {109}
        # Settings holding AuthorVesting without the founding money rows, with
        # either value, select no money terms. No decoder produces them.
        for value in (1, 0):
            settings = dict(parameters.decode(parameters.table()))
            settings[parameters.VESTING_FLAG] = (value, 0, 1, "flag")
            for paid in (accepted, []):
                book = ledger.Ledger()
                book.settings = settings
                with self.assertRaisesRegex(ValueError, "partial founding money rows"):
                    book.award_block(9, producer, 400 if paid else 0, 0, paid)
        # A founding table pays authors only through its lots.
        book = ledger.Ledger()
        book.settings = SETTINGS
        assert book.award_block(9, producer, 0, 0, [])[0] == r.BLOCK_PAY
        with self.assertRaisesRegex(ValueError, "founding money terms"):
            book.award_block(10, producer, 400, 0, accepted)

    def test_one_award_pays_all_seven_parts_and_returns_the_pledge(self):
        case = VECTOR["chains"]["author"]
        walk = self.run_chain(case)
        author, commit = bytes.fromhex(case["author"]), u8(case["award_height"]) * 32
        assert walk.book.spendable(author) == int(case["award"]) + int(case["pledge"])
        assert lot(walk.book, commit) is None and pledge(walk.book, commit) is None
        assert not any(walk.book.roles(author).values())

    def test_author_who_is_the_producer_keeps_mining_pay_on_its_own_unlock(self):
        case = VECTOR["chains"]["author_is_producer"]
        h = case["award_height"]
        producer = bytes.fromhex(case["producer"])
        walk = self.run_chain(case, stop=h)
        pay = int.from_bytes(walk.book.values[17, u64(h + 100) + producer][2:18], "little")
        assert pay == r.BLOCK_PAY + int(case["producer_cut"])
        held = lot(walk.book, u8(h) * 32)
        assert (held.author, held.principal) == (producer, int(case["award"]))
        assert all(at <= h + 100 for at, _ in walk.book.due), "no lot part is an immature credit"
        self.run_chain(case)

    def test_reorg_across_a_due_height_and_an_undone_award(self):
        case = VECTOR["chains"]["author"]
        author, producer = bytes.fromhex(case["author"]), bytes.fromhex(case["producer"])
        award, bond = int(case["award"]), int(case["pledge"])
        h = case["award_height"]
        commit = u8(h) * 32
        first, amount = parts(h, award)[0]
        parent = self.run_chain(case, stop=first - 1)
        siblings = []
        for who in (producer, bytes.fromhex(VECTOR["reorg"]["other_producer"])):
            branch = parent.copy()
            branch.block(who)
            held = lot(branch.book, commit)
            assert branch.book.spendable(author) == amount + bond
            assert (held.unpaid, held.next) == (award - amount, 1)
            assert branch.supply == parent.supply + r.BLOCK_PAY == branch.book.total
            siblings.append(branch)
        assert siblings[0].book.committed_root() != siblings[1].book.committed_root()
        assert parent.book.spendable(author) == 0 and lot(parent.book, commit).unpaid == award
        assert parent.book.total == parent.supply
        # Undo the award itself: without the edit the pledge returns at b + 1.
        before = self.run_chain(case, stop=h - 1)
        without = before.copy()
        without.block(producer)
        assert lot(without.book, commit) is None and fund(without.book) == 0
        assert without.supply == before.supply + r.BLOCK_PAY == without.book.total
        after = without.copy()
        after.block(producer)
        assert pledge(after.book, commit) is None and after.book.spendable(author) == bond

    def test_two_edits_by_one_author_are_separate_lots(self):
        case = VECTOR["two_edits"]
        author, producer = bytes.fromhex(case["author"]), bytes.fromhex(case["producer"])
        at = case["height"]
        commits = [u8(i + 1) * 32 for i in range(len(case["gains"]))]
        walk = Walk()
        while walk.height + 1 < at:
            walk.block(producer)
            if walk.height == 1:
                for commit in commits:
                    walk.pledge(commit, author, at)
        accepted = [(commit, author, gain, None) for commit, gain in zip(commits, case["gains"], strict=True)]
        gross, payout = walk.block(producer, accepted)
        assert gross == int(case["gross"]) and payout == [int(v) for v in case["pay"]]
        assert fund(walk.book) == int(case["fund_share"]) and walk.book.total == walk.supply
        lots = [r.parts(lot(walk.book, commit).principal, lot(walk.book, commit).origin) for commit in commits]
        assert lots == [[(due, int(v)) for due, v in expected] for expected in case["lots"]]
        # Summing the awards first would round differently; lots never coalesce.
        summed = [int(v) for _, v in case["summed_first"]]
        totals = [sum(schedule[i][1] for schedule in lots) for i in range(7)]
        assert totals != summed and sum(totals) == sum(summed)
