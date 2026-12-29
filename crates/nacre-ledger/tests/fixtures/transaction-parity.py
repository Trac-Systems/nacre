"""Regenerate the Rust conformance vectors using the Python reference.

Run from the repository root with PYTHONPATH=. and the reference venv.
"""
from pathlib import Path
from hashlib import sha256
from dataclasses import replace
from types import SimpleNamespace

from reference.py.nacre_ref import bounties, market, parameters, payments, upgrade
from reference.py.nacre_ref.authority import ChangeAuthority
from reference.py.nacre_ref.consensus import Session
from reference.py.nacre_ref.crypto import TestKey
from reference.py.nacre_ref.ledger import Account, Ledger
from reference.py.nacre_ref.model import Model
from reference.py.nacre_ref.nbe import H, Z, blob, option, seq, string, u8, u16, u32, u64, u128
from reference.py.nacre_ref.scorer import Work
from reference.py.nacre_ref.transactions import ExamSeal, MiningGrantAction, Participant, Tx, settle
from reference.py.tests.test_transaction_conformance import network, proposal, tokenizer_objects

NET = u32(1) + u32(0)

A = TestKey(b"\1" * 32, b"\2" * 32)
B = TestKey(b"\3" * 32, b"\4" * 32)
C = TestKey(b"\5" * 32, b"\6" * 32)
rows = []


def funded(balance=20_000_000):
    return Ledger({A.account: Account(balance, auth=A.rule),
                   B.account: Account(balance, auth=B.rule)})


def run(label, before, height, *actions, key=A, limit=800_000, status=0, participant=None, sponsor=None,
        **context):
    participant = participant or Participant(key.account, nonce=before.accounts[key.account].lanes[0])
    payer = Participant(sponsor.account, nonce=before.accounts[sponsor.account].lanes[0]) if sponsor else None
    tx = Tx(NET, participant, actions, limit, 0, height, sponsor=payer, max_base=context.get("base", 1))
    signed = tx.signed(key, sponsor)
    try:
        after, result = settle(before, [signed], NET, height, **context)
    except ValueError:
        assert status is None, label
        after, receipt, units, burned, work = before, None, 0, 0, 0
    else:
        assert result["bills"][0]["status"] == status, (label, result["bills"])
        receipt, = result["receipts"]
        units, burned, work = (result[k] for k in ("units", "burn", "work"))
    leaves = [blob(u8(space) + ident) + blob(value)
              for _, (space, ident), value in before.indexed()]
    pool = before.exams.base.id if before.exams else Z
    rules = context["parent"].rules if "parent" in context else Z
    # The parent base rate B; settlement derives the deposit rate from it.
    rows.append(string(label) + u64(height) + u128(context.get("base", 1))
                + u128(before.parameter(8, "ExamDeposit")) + u32(before.parameter(6, "HeaderBytes"))
                + u32(before.parameter(6, "AuthorityBytes")) + u32(before.parameter(6, "RevealBytes"))
                + pool + rules + u128(before.total) + before.committed_root()
                + seq(leaves) + blob(signed) + option(None if receipt is None else blob(receipt))
                + u64(units) + u128(burned) + u128(work)
                + after.committed_root())
    return after, tx


def obj(tx, space, index=0):
    return H("object-id", tx.id + u16(index) + u32(0) + u8(space))


# Parent base rate at which the deposit rate is 2 units per byte:
# max(1, ceil(64 x 31250 / 1000000)) = 2.
ACTIVE_BASE = 31_250


def status_of(before, height, *actions, key=A, limit=800_000, **context):
    tx = Tx(NET, Participant(key.account, nonce=before.accounts[key.account].lanes[0]), actions, limit, 0, height,
            max_base=context.get("base", 1))
    try:
        _, result = settle(before, [tx.signed(key)], NET, height, **context)
    except ValueError:
        return None
    return result["bills"][0]["status"]


def least_funding(book, account, height, *actions, **context):
    """The least balance of `account` with which the step succeeds."""
    low, high = 0, book.accounts[account].balance
    assert status_of(book, height, *actions, **context) == 0
    while low < high:
        middle = (low + high) // 2
        trial = book.copy()
        trial.accounts[account] = replace(trial.accounts[account], balance=middle)
        if status_of(trial, height, *actions, **context) == 0:
            high = middle
        else:
            low = middle + 1
    return low


def setting(book, file, name, value):
    book.settings = dict(book.settings or parameters.defaults())
    book.settings[file, name] = (value, *book.settings[file, name][1:])


ok, _ = run("28_abcdef", funded(), 2, payments.Payment(28, string("abcdef") + u8(1)))
run("28_abc", funded(), 2, payments.Payment(28, string("abc") + u8(1)), status=1)
assert int.from_bytes(rows[0][-72:-64], "little") == 212_752
assert int.from_bytes(rows[1][-72:-64], "little") == 57_824
run("28_exhausted", funded(), 2, payments.Payment(28, string("abcdef") + u8(1)),
    limit=200_000, status=2)
run("28_later_action_reverts", funded(), 2, payments.Payment(28, string("abcdef") + u8(1)),
    payments.Payment(28, string("abc") + u8(1)), status=1)
renewed, _ = run("29_renew", ok, 3, payments.Payment(29, string("abcdef") + u8(1)))
moved, _ = run("30_transfer", renewed, 4, payments.Payment(30, string("abcdef") + B.account))
run("31_retarget", moved, 5, payments.Payment(31, string("abcdef") + B.account), key=B)
run("28_replace", moved, 2 + 2 * payments.YEAR + payments.GRACE,
    payments.Payment(28, string("abcdef") + u8(1)), key=B)

book, create = run("32_fungible", funded(), 2,
                   payments.Payment(32, b"\0\2" + option(u128(100)) + option(A.account) + Z))
asset = obj(create, 10)
for name, to in (("33_fund_holder", A.account), ("33_fund_existing_recipient", B.account)):
    book, _ = run(name, book, 3, payments.Payment(33, asset + to + u128(10) + option(None)))
run("00_existing_fungible_holder", book, 4, payments.Payment(0, B.account + asset + u128(1)))
run("00_delete_fungible_balance", book, 4, payments.Payment(0, B.account + asset + u128(10)))
run("01_asset_batch", book, 4, payments.Payment(1, asset + seq([B.account + u128(1), A.account + u128(1)])))
run("01_asset_batch_rolls_back", book, 4,
    payments.Payment(1, asset + seq([B.account + u128(1), B.account + u128(10)])), status=1)
run("34_burn", book, 4, payments.Payment(34, asset + u128(10)))
run("35_clear_authority", book, 4, payments.Payment(35, asset + option(None)))

unique, tx = run("32_unique", funded(), 2,
                 payments.Payment(32, b"\1" + option(u64(2)) + option(A.account) + Z))
item = obj(tx, 10)
unique, _ = run("33_mint_unique", unique, 3,
                payments.Payment(33, item + A.account + u128(1) + option(Z)))
unique, _ = run("00_transfer_unique", unique, 4, payments.Payment(0, B.account + item + u128(1)))
run("34_burn_unique", unique, 5, payments.Payment(34, item + u128(1)), key=B)

principal = Z + u128(400_000) + B.account
locked, tx = run("09_time_lock", funded(), 2, payments.Payment(9, principal + u64(4)))
run("11_time_claim", locked, 4, payments.Payment(11, obj(tx, 4) + option(None)), key=B)
run("11_early_claim", locked, 3, payments.Payment(11, obj(tx, 4) + option(None)), key=B, status=1)
for kind, digest in ((0, sha256(b"parity").digest()), (1, H("htlc", b"parity"))):
    locked, tx = run(f"10_hash_lock_{kind}", funded(), 2,
                     payments.Payment(10, principal + u8(kind) + digest + u64(5)))
    run(f"11_hash_claim_{kind}", locked, 4,
        payments.Payment(11, obj(tx, 4) + option(blob(b"parity"))), key=B)
    run(f"12_hash_refund_{kind}", locked, 5, payments.Payment(12, obj(tx, 4)), key=B)

escrow, tx = run("13_escrow", funded(), 2, payments.Payment(13, principal + B.account + u64(5)))
run("14_escrow_release", escrow, 3, payments.Payment(14, obj(tx, 5)))
run("15_escrow_refund", escrow, 5, payments.Payment(15, obj(tx, 5)), key=B)
stream, tx = run("16_stream", funded(), 2, payments.Payment(16, principal + u64(3) + u64(7) + u64(4)))
stream, _ = run("17_stream_claim", stream, 4, payments.Payment(17, obj(tx, 6)), key=B)
run("17_stream_completion", stream, 7, payments.Payment(17, obj(tx, 6)), key=B)
run("18_stream_cancel", stream, 5, payments.Payment(18, obj(tx, 6)))
schedule, tx = run("19_schedule", funded(), 2,
                   payments.Payment(19, principal + u64(3) + u64(2) + u64(3)))
schedule, _ = run("20_schedule_claim", schedule, 3, payments.Payment(20, obj(tx, 18)), key=B)
run("20_schedule_completion", schedule, 7, payments.Payment(20, obj(tx, 18)), key=B)
run("21_schedule_cancel", schedule, 5, payments.Payment(21, obj(tx, 18)))

stake, tx = run("25_stake", funded(), 2, market.MarketAction(25, u8(0) + u128(400_000) + u64(2)))
stake, _ = run("26_unstake", stake, 3, market.MarketAction(26, obj(tx, 8)))
run("27_withdraw", stake, 5, market.MarketAction(27, obj(tx, 8)))
run("27_withdraw_before_due", stake, 4, market.MarketAction(27, obj(tx, 8)), status=1)

test = bounties.BountyReveal(Z, (((0,) * 129, 1),))
bounty, tx = run("22_bounty_open", funded(), 2,
                 bounties.BountyOpen(400_000, H("bounty-test", test.test()), 100, 1, 20, 21))
run("24_bounty_refund", bounty, 22, bounties.BountySettle(obj(tx, 7)))

run("23_empty_panel_reveal", bounty, 21, bounties.BountyReveal(obj(tx, 7), test.jobs))
run("23_wrong_commitment", bounty, 21, bounties.BountyReveal(obj(tx, 7), (((1,) * 129, 1),)), status=1)
run("23_empty_panel_write_exhaustion", bounty, 21, bounties.BountyReveal(obj(tx, 7), test.jobs),
    limit=80_000, status=2)
empty = bounties.BountyReveal(Z, ())
empty_bounty, empty_tx = run("22_empty_test_commitment", funded(), 2,
                             bounties.BountyOpen(400_000, H("bounty-test", empty.test()), 100, 1, 20, 21))
run("23_empty_test_reverts", empty_bounty, 21, replace(empty, key=obj(empty_tx, 7)), status=1)
scoped = bounty.copy()
scoped.install_session(B.account, Session(C.public, 0, 30, (1 << 22) | (1 << 23) | (1 << 24),
                                         1_000_000, recipients=(A.account,)), 3)
session = Participant(B.account, session=0)
run("22_scoped_bounty_funding", scoped, 3, bounties.BountyOpen(400_000, Z, 100, 1, 20, 21),
    key=C, participant=session, status=1)
run("23_scoped_empty_panel", scoped, 21, bounties.BountyReveal(obj(tx, 7), test.jobs), key=C, participant=session)
run("24_scoped_bounty_refund", scoped, 22, bounties.BountySettle(obj(tx, 7)), key=C, participant=session)
scoped.sessions[B.account, 0] = replace(scoped.sessions[B.account, 0], recipients=(B.account,))
run("24_scoped_bounty_disallowed_refund", scoped, 22, bounties.BountySettle(obj(tx, 7)),
    key=C, participant=session, status=1)

model = Model()
ceiling = 2*Work(model).bounty_reserve()
tagged, tx = run("22_bounty_for_known_author", funded(), 2,
                 bounties.BountyOpen(400_000, Z, ceiling, 1, 20, 21))
bounty_id = obj(tx, 7)
tagged.bounties[bounty_id].tag(tagged, 20, 0, (Z, B.account, 1, bounty_id),
                             SimpleNamespace(before=model, after=model), Z, 10*ceiling)
tagged.install_session(B.account, Session(C.public, 0, 30, 1 << 24, 1_000_000, recipients=()), 3)
run("24_scoped_known_author_unlisted_depositor", tagged, 22, bounties.BountySettle(bounty_id),
    key=C, participant=session)
tagged.install_session(A.account, Session(C.public, 0, 30, 1 << 24, 1_000_000, recipients=()), 3)
run("24_scoped_disallowed_author", tagged, 22, bounties.BountySettle(bounty_id),
    key=C, participant=Participant(A.account, nonce=1, session=0), status=1)

sponsored = funded()
sponsored.install_session(A.account, Session(C.public, 0, 30, 1 | (1 << 22), 1, lane=3), 1)
run("00_allowance_before_write_budget", sponsored, 2, (B.account, 2), key=C,
    participant=Participant(A.account, lane=3, session=0), sponsor=B, limit=120_000, status=1)
run("22_allowance_before_write_budget", sponsored, 2, bounties.BountyOpen(400_000, Z, 100, 1, 20, 21),
    key=C, participant=Participant(A.account, lane=3, session=0), sponsor=B, limit=120_000, status=1)

one, _ = run("33_fund_last_unit", book, 4, payments.Payment(33, asset+A.account+u128(1)+option(None)))
one, _ = run("34_remove_recipient_balance", one, 5, payments.Payment(34, asset+u128(10)), key=B)
pay = payments.Payment(0, B.account+asset+u128(11))
run("00_active_storage_rate", one, 6, pay, base=ACTIVE_BASE)
# One unit short of the deposit at the active rate before the return.
short = least_funding(one, A.account, 6, pay, base=ACTIVE_BASE) - 1
one.accounts[A.account] = replace(one.accounts[A.account], balance=short)
run("00_active_storage_rate_before_return", one, 6, pay, status=1, base=ACTIVE_BASE)
name = ok.copy()
renewal = payments.Payment(28, string("abcdef")+u8(1))
short = least_funding(name, A.account, 2+payments.YEAR+payments.GRACE, renewal, base=ACTIVE_BASE) - 1
name.accounts[A.account] = replace(name.accounts[A.account], balance=short)
run("28_active_storage_rate_before_return", name, 2+payments.YEAR+payments.GRACE, renewal, status=1,
    base=ACTIVE_BASE)

authority = funded()
setting(authority, 6, "HeaderBytes", 16_384)
keys = sorted(TestKey(bytes([i])*48, bytes([i+1])*32).public for i in (1, 3, 5))
slh_threshold = u8(1)+u16(3)+seq(k+u16(1) for k in keys)
run("02_mining_header_cap_allows_threshold", authority, 2, ChangeAuthority(2, slh_threshold))
recovery_rule = u8(2)+A.rule+slh_threshold+u32(1)
run("02_mining_header_cap_allows_recovery", authority, 2, ChangeAuthority(2, recovery_rule))
limited = funded()
setting(limited, 6, "AuthorityBytes", 16_384)
run("02_active_authority_cap_checks_recovery_path", limited, 2, ChangeAuthority(2, recovery_rule), status=1)
limited = funded()
setting(limited, 6, "RevealBytes", 16_384)
run("02_active_reveal_cap", limited, 2, ChangeAuthority(2, slh_threshold), status=1)
authority = funded()
keys = sorted(key.public for key in (A, B, C))
threshold_rule = ChangeAuthority(2, u8(1)+u16(3)+seq(k+u16(1) for k in keys))
# One unit short of the rule deposit at the active rate.
short = least_funding(authority, A.account, 2, threshold_rule, base=ACTIVE_BASE) - 1
authority.accounts[A.account] = replace(authority.accounts[A.account], balance=short)
run("02_active_authority_rate", authority, 2, threshold_rule, status=1, base=ACTIVE_BASE)
grant = ChangeAuthority(3, C.public+option(None)+u64(10)+seq([])+option(None)+u64(1)+u16(0)+seq([]))
authority.accounts[A.account] = replace(authority.accounts[A.account], balance=20_000_000)
run("03_active_grant_rate", authority, 2, grant, base=ACTIVE_BASE)
slh = TestKey(b"x"*48, b"y"*32)
authority.accounts[A.account] = Account(40_000_000, u8(2)+slh.rule+slh.rule+u32(1))
run("05_active_recovery_rate", authority, 2, ChangeAuthority(5, A.rule), key=slh,
    participant=Participant(A.account, recovery=True), base=ACTIVE_BASE)

mining = funded()
run("42_active_mining_grant_rate", mining, 2, MiningGrantAction(C.public, 1_000_000), base=ACTIVE_BASE)

service, bond_tx = run("25_provider_stake", funded(500_000_000_000), 2,
                       market.MarketAction(25, u8(1) + u128(market.BOND) + u64(2)))
bond_id = obj(bond_tx, 8)
peer = TestKey(b"\5" * 32, b"\6" * 32).public[-32:]
first = TestKey(b"\7" * 32, b"\10" * 32)
second = TestKey(b"\11" * 32, b"\12" * 32)
kem = b"\x09" + b"\0" * 1183 + b"\x11" * 32
provider = peer + kem + blob(first.public) + bond_id
service, _ = run("51_enroll", service, 3, market.MarketAction(51, provider))
run("51_duplicate_provider", service, 4, market.MarketAction(51, provider), status=1)
service, _ = run("52_rotate", service, 4,
                 market.MarketAction(52, peer + kem + blob(second.public) + bond_id))
scoped = service.copy()
scoped.install_session(B.account, Session(C.public, 0, 10, (1 << 36) | (1 << 37), 1,
                                         recipients=(A.account,)), 4)
session = Participant(B.account, session=0)
run("36_allowance_before_write_budget", scoped, 5,
    market.MarketAction(36, A.account+u128(500_000)+u64(8)+blob(first.public)),
    key=C, participant=session, sponsor=A, limit=160_000, status=1)
run("52_retired_key", service, 5, market.MarketAction(52, provider), status=1)
run("26_unstake_disables_provider", service, 5, market.MarketAction(26, bond_id))
tab, tab_tx = run("36_tab_open", service, 5,
                  market.MarketAction(36, A.account + u128(500_000) + u64(8) + blob(first.public)),
                  key=B)
tab_id = obj(tab_tx, 12)
scoped = tab.copy()
scoped.install_session(B.account, Session(C.public, 0, 10, 1 << 37, 1, recipients=(A.account,)), 5)
run("37_allowance_before_write_budget", scoped, 6, market.MarketAction(37, tab_id+u128(500_000)),
    key=C, participant=Participant(B.account, nonce=1, session=0), sponsor=A, limit=120_000, status=1)
tab, _ = run("37_tab_top_up", tab, 6, market.MarketAction(37, tab_id + u128(500_000)), key=B)
core = u16(1) + NET + tab_id + u64(1) + u128(350_000)
signature = first.witness(NET, "tab-total", core)
run("38_tab_redeem", tab, 7, market.MarketAction(38, core + blob(signature)))
for chain, expected in ((0, None), (2, 1)):
    other_net = core[:2]+u32(chain)+core[6:]
    run(f"38_nested_network_{chain}", tab, 7, market.MarketAction(38, other_net+blob(signature)), status=expected)
run("39_tab_too_early", tab, 151, market.MarketAction(39, tab_id), key=B, status=1)
run("39_tab_close", tab, 152, market.MarketAction(39, tab_id), key=B)

parent = network().parent
book = funded(50_000_000_000)
book.exams = parent.book.exams.copy()
action, objects = proposal(parent, title="")
run("50_empty_title", book, 3000, action, parent=parent,
    postings=upgrade.Postings(network(), objects | tokenizer_objects()))

setting(book, 8, "ExamDeposit", 2_000_000)
# ExamDeposit plus 32768 opening bytes at deposit rate 1.
run("56_active_seal_minimum", book, 2, ExamSeal(book.exams.base.id, 0, Z, 2_000_000 + 32_768))

Path(__file__).with_name("transaction-parity.nbe").write_bytes(seq(rows))
