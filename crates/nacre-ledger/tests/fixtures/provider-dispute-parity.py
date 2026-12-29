"""Regenerate tag 53 vectors with PYTHONPATH=reference/py and the reference venv."""
from dataclasses import dataclass, replace
from pathlib import Path

from nacre_ref import market
from nacre_ref.consensus import BUDGET, Pending
from nacre_ref.crypto import TestKey
from nacre_ref.edits import Change, fixture
from nacre_ref.history import Release, ReleaseIndex
from nacre_ref.ledger import Account, Ledger
from nacre_ref.model import Model, NACRE, TINY
from nacre_ref.nbe import H, V1, blob, option, seq, string, u8, u16, u32, u64, u128
from nacre_ref.scorer import Tiny, Work
from nacre_ref.transactions import Participant, Tx, decode_signed, inclusion, settle
from nacre_ref.upgrade import Caps

NET = u32(1) + u32(0)
FORK = u32(1) + u32(7)
OWNER = TestKey(b"\1"*32, b"\2"*32)
CLIENT = TestKey(b"\3"*32, b"\4"*32)
OLD_KEY = TestKey(b"\5"*32, b"\6"*32)
NEW_KEY = TestKey(b"\7"*32, b"\10"*32)
PEER = CLIENT.public[-32:]
KEM = b"\x09" + b"\0"*1183 + b"\x11"*32
ZERO = Model()
CHANGED, _ = fixture(1).apply(ZERO, 42, fixture(1).declaration(42))
OTHER_PROFILE = Model(NACRE)
GROWN = Model(Change(2, 1, 32).transform(TINY))
MODELS = (ZERO, CHANGED, OTHER_PROFILE, GROWN)
assert Tiny(ZERO).predict([42, 1]).choose(None, 1) == 0
assert Tiny(CHANGED).predict([42, 1]).choose(None, 1) == 1


def signed(book, key, actions, h, limit=1_000_000, net=NET, sponsor=None):
    def participant(who):
        return Participant(who.account, nonce=book.accounts[who.account].lanes[0])
    tx = Tx(net, participant(key), tuple(actions), limit, 0, h,
            None if sponsor is None else participant(sponsor))
    return tx, tx.signed(key, sponsor)


def apply(book, key, height, *actions):
    tx, wire = signed(book, key, actions, height)
    after, result = settle(book, [wire], NET, height)
    assert result["bills"][0]["status"] == 0, result["bills"]
    return after, tx


def object_id(tx, space, index=0):
    return H("object-id", tx.id + u16(index) + u32(0) + u8(space))


def action(tag, fields):
    return market.MarketAction(tag, fields)


opening = Ledger({key.account: Account(500_000_000_000, auth=key.rule)
                  for key in (OWNER, CLIENT)})
bond = action(25, u8(1) + u128(market.BOND + 1) + u64(20))
staked, tx = apply(opening, OWNER, 2, bond, bond)
OLD, NEW = [object_id(tx, 8, i) for i in range(2)]
enrolled, _ = apply(staked, OWNER, 3, action(51, PEER + KEM + blob(OLD_KEY.public) + OLD))
served, tx = apply(enrolled, CLIENT, 4,
                   action(36, OWNER.account + u128(5_000_000) + u64(40) + blob(CLIENT.public)))
TAB = object_id(tx, 12)
rotated, _ = apply(served, OWNER, 5, action(52, PEER + KEM + blob(NEW_KEY.public) + NEW))
total = V1 + NET + TAB + u64(1) + u128(5)
redeemed, _ = apply(rotated, OWNER, 6, action(38, total + blob(CLIENT.witness(NET, "tab-total", total))))
exiting, _ = apply(redeemed, OWNER, 7, action(26, NEW))


@dataclass(frozen=True)
class Historical:
    height: int
    book: Ledger
    model: Model = ZERO
    net: bytes = NET
    caps: object = None
    ancestors: tuple = ()
    release_index: ReleaseIndex | None = None

    def ancestor(self, height):
        return self.ancestors[height]

    @property
    def retain(self):
        return self.book.parameter(6, "Retain")

    @property
    def service_score_budget(self):
        return self.caps.work if self.caps is not None else BUDGET

    @property
    def id(self):
        return bytes([self.height + 1])*32 if self.height < 255 else H("infer-request", u64(self.height))

    @property
    def release(self):
        return self.model.release(self.net, self.id, self.height)


class Branch:
    """Supply authenticated ancestor inputs to the reference settlement harness."""
    def __init__(self, blocks):
        self.blocks = blocks
        self.ids = [b.id for b in blocks]

    def ancestor(self, height):
        return replace(self.blocks[height], ancestors=self.blocks)


BASE = tuple(Historical(h, book, CHANGED if h >= 4 else ZERO)
             for h, book in enumerate((opening, opening, staked, enrolled, served, rotated, redeemed)))
R, S = BASE[3:5]


def damage(signature):
    return signature[:-1] + bytes([signature[-1] ^ 1])


def dispute(*, output=(1, 0), position=1, reason=1, prompt=(42,), limit=2, seed=None,
            sequence=1, request_net=NET, receipt_net=None, quote_net=None,
            tab=TAB, owner=OWNER.account, epoch=0, anchor=S.id, release=R.release,
            listed=None, peer=PEER, prices=(1, 1), maxima=None, context=64, cap=3, until=4,
            quote_owner=None, quote_epoch=None, changed_quote_hash=False,
            corrupt_request_hash=False, corrupt_output_hash=False, receipt_change=None,
            receipt_key=OLD_KEY, quote_key=OLD_KEY, bad_receipt_sig=False, bad_quote_sig=False,
            raw_mode=None, sorted_quote=True, short_sig=False):
    price_bytes = b"".join(map(u128, prices))
    maxima = prices if maxima is None else maxima
    releases = [release] if listed is None else listed
    if sorted_quote:
        releases = sorted(releases)
    quote = (V1 + (quote_net or request_net) + (quote_owner or owner)
             + u64(epoch if quote_epoch is None else quote_epoch) + peer
             + seq(releases) + price_bytes
             + u32(context) + u32(cap) + u32(0) + u64(until))
    quote_sig = quote_key.witness(quote_net or request_net, "provider-announce", quote)
    qid = H("provider-quote", quote)
    request = (V1 + request_net + tab + u64(sequence) + owner + u64(epoch)
               + anchor + release + (bytes(32) if changed_quote_hash else qid)
               + seq(map(u32, prompt)) + (option(seed) if raw_mode is None else raw_mode) + u32(limit) + b"".join(map(u128, maxima)))
    generation = seq(map(u32, output)) + u8(reason)
    bill = (prices[0]*len(prompt) + prices[1]*len(output) + 999999)//1000000
    receipt = (V1 + (receipt_net or request_net) + owner + u64(epoch) + anchor + release + tab
               + u64(sequence) + (bytes(32) if corrupt_request_hash else H("infer-request", request))
               + (bytes(32) if corrupt_output_hash else H("infer-output", generation))
               + u32(len(prompt)) + u32(len(output)) + price_bytes + u128(bill))
    if receipt_change is not None:
        offset, value = receipt_change
        receipt = receipt[:offset] + value + receipt[offset+len(value):]
    receipt_sig = receipt_key.witness(receipt_net or request_net, "provider-response", receipt)
    if short_sig:
        receipt_sig = receipt_sig[:-1]
    proof = (receipt + blob(damage(receipt_sig) if bad_receipt_sig else receipt_sig)
             + request + quote + blob(damage(quote_sig) if bad_quote_sig else quote_sig)
             + generation + u32(position))
    return action(53, proof)


books, cases = [], []


def book_ref(book):
    for index, known in enumerate(books):
        if known is book:
            return u32(index)
    books.append(book)
    return u32(len(books)-1)


def encode_book(book):
    return (u128(book.total) + book.committed_root()
            + seq(blob(u8(space) + ident) + blob(value)
                  for _, (space, ident), value in book.indexed()))


def run(label, evidence, *, before=redeemed, history=BASE, height=7, limit=1_000_000,
        net=NET, sponsor=None, status=0, available=BUDGET, failure=None, expiry=False,
        outer_edit=None, outer_net=None, deadline=None, stable=False):
    tx, wire = signed(before, CLIENT, [evidence], height if deadline is None else deadline,
                      limit, outer_net or net, sponsor)
    if outer_edit:
        wire = outer_edit(tx)
    if len(history) < height:
        history += tuple(Historical(h, before, CHANGED) for h in range(len(history), height))
    chain = Branch(history)
    reserve = max(market.historical_jobs(chain, before, height), default=0)
    retained = (b for b in history if not stable or b.height >= height-16 or b.height in (0, 3984, 5990))
    case = (string(label) + book_ref(before) + u64(height) + net + u128(available)
            + seq(b.release + u128(market.budget(b)) + book_ref(b.book) for b in retained)
            + u128(reserve) + blob(wire))
    opening_root = before.committed_root()
    if failure:
        try:
            settle(before, [wire], net, height, parent=None if failure == 3 else chain,
                   available_work=available)
        except (ValueError, Pending) as error:
            if failure == 1:
                assert "dispute work" in str(error), (label, error)
            if failure == 3:
                assert "service history" in str(error), (label, error)
            print(label, f"failure={failure}")
        else:
            raise AssertionError(label)
        assert before.committed_root() == opening_root
        cases.append(case + u8(failure))
        return
    after, result = settle(before, [wire], net, height, parent=chain, available_work=available)
    assert result["bills"][0]["status"] == status, (label, result["bills"])
    assert before.committed_root() == opening_root
    expired = None
    if expiry:
        expired = after.copy()
        expired.begin(height+17, None)
        assert not expired.dispute_due
    cases.append(case + u8(0) + blob(result["receipts"][0]) + u64(result["units"])
                 + u128(result["burn"]) + u128(result["work"]) + u128(result["check_work"])
                 + after.committed_root()
                 + option(None if expired is None else expired.committed_root()))
    print(label, f"status={status} units={result['units']} work={result['work']} burn={result['burn']}")
    return after


good = dispute()
bad = dispute(output=(1, 1))
conform = run("conform_after_rotation_and_tab_redemption", good, expiry=True)
slash = run("slash_rotated_stake_and_start_replacement_exit", bad, expiry=True)
assert slash.providers[OWNER.account].frozen == 4039
assert slash.stakes[NEW].release == 27 and OLD not in slash.stakes
run("slash_with_replacement_already_exiting", bad, before=exiting, height=8)
run("conform_on_split_using_ancestor_domain", good, net=FORK)
run("conform_on_last_filing_height", good, height=19)
run("duplicate_conforming_verdict", good, before=conform, height=8, status=1)
run("second_position_in_same_response", dispute(position=0), before=conform, height=8)
run("already_consumed_stake", good, before=slash, height=8, status=1)

seed = bytes([12])*32
picked = Tiny(ZERO).predict([42, 1]).choose(seed, 1)
run("seeded_conform_at_nonzero_position", dispute(seed=seed, output=(1, picked)))
prediction = Tiny(ZERO).predict([42])
seed0 = next(u32(i)*8 for i in range(500_000)
             if prediction.choose(u32(i)*8, 0) in (154820, 154827, 154829))
stop = prediction.choose(seed0, 0)
run("conform_first_stop", dispute(seed=seed0, output=(stop,), position=0, reason=0))
run("stop_before_end", dispute(seed=seed0, output=(stop, 0), position=0, reason=1))
run("stop_with_wrong_reason", dispute(seed=seed0, output=(stop,), position=0, reason=1))
run("prompt_stop_does_not_end_generation", dispute(prompt=(154820, 42)))
for name, changes in (
    ("generation_over_limit", dict(output=(1, 0, 0))),
    ("generation_under_limit", dict(limit=3)),
    ("unknown_generation_reason", dict(reason=255)),
    ("receipt_provider", dict(receipt_change=(10, bytes([88])*32))),
    ("receipt_epoch", dict(receipt_change=(42, u64(8)))),
    ("receipt_anchor", dict(receipt_change=(50, bytes([99])*32))),
    ("receipt_release", dict(receipt_change=(82, S.release))),
    ("receipt_tab", dict(receipt_change=(164, bytes([88])*32))),
    ("receipt_sequence", dict(receipt_change=(196, u64(8)))),
    ("receipt_input_count", dict(receipt_change=(268, u32(7)))),
    ("receipt_output_count", dict(receipt_change=(272, u32(7)))),
    ("receipt_price", dict(receipt_change=(276, u128(7)))),
    ("receipt_cost", dict(receipt_change=(308, u128(7)))),
):
    result = run("violation_" + name, dispute(**changes))
    assert OLD not in result.stakes

for name, changes in (
    ("position", dict(position=2)),
    ("empty_output", dict(output=())),
    ("empty_prompt", dict(prompt=())),
    ("zero_sequence", dict(sequence=0)),
    ("zero_limit", dict(limit=0)),
    ("prompt_limit_overflow", dict(limit=32768)),
    ("actual_count_overflow", dict(output=(0,)*32768, position=0)),
    ("prompt_id", dict(prompt=(154880,))),
    ("output_id", dict(output=(1, 154880))),
    ("wrong_request_preimage", dict(corrupt_request_hash=True)),
    ("wrong_output_preimage", dict(corrupt_output_hash=True)),
    ("wrong_quote_preimage", dict(changed_quote_hash=True)),
    ("receipt_domain", dict(receipt_net=FORK)),
    ("quote_domain", dict(quote_net=FORK)),
    ("request_domain", dict(request_net=FORK)),
    ("quote_account", dict(quote_owner=CLIENT.account)),
    ("quote_epoch", dict(quote_epoch=2)),
    ("historical_epoch", dict(epoch=1)),
    ("peer", dict(peer=OWNER.public[-32:])),
    ("empty_releases", dict(listed=[])),
    ("request_release_not_listed", dict(listed=[S.release])),
    ("output_cap", dict(cap=1)),
    ("quote_caps", dict(cap=3, context=3)),
    ("context_count", dict(cap=2, context=3, prompt=(42, 42))),
    ("too_large_context", dict(context=1048577)),
    ("price_maxima", dict(maxima=(0, 1))),
    ("stale_quote", dict(until=3)),
    ("wrong_branch_anchor", dict(anchor=bytes([99])*32)),
    ("anchor_before_release", dict(anchor=R.id, release=S.release)),
    ("wrong_release_block", dict(release=R.release[:10] + bytes([99])*32 + R.release[42:])),
    ("wrong_release_model", dict(release=R.release[:50] + CHANGED.id)),
    ("wrong_release_domain", dict(release=R.release[:2] + FORK + R.release[10:])),
    ("future_quote_release", dict(listed=[R.release, BASE[5].release])),
    ("wrong_tab", dict(tab=bytes(32))),
    ("too_expensive", dict(prices=(5_000_001_000_000, 1))),
    ("maximum_prices", dict(prices=((1<<128)-1,)*2, limit=32767, context=32769, cap=32767)),
    ("quote_signature", dict(bad_quote_sig=True)),
    ("receipt_signature", dict(bad_receipt_sig=True)),
    ("retired_signer_for_new_statement", dict(quote_key=NEW_KEY, receipt_key=NEW_KEY)),
):
    run("revert_" + name, dispute(**changes), status=1,
        limit=3_000_000 if name == "actual_count_overflow" else 1_000_000)
run("revert_filing_after_window", good, height=20, status=1)
run("revert_filing_at_release", dispute(release=S.release), height=4, history=BASE[:4], status=1)

def at_anchor(**changes):
    return BASE[:4] + (replace(S, **changes),) + BASE[5:]

past = served.copy()
record = past.providers[OWNER.account]
replace(record, status=2).save(past, OWNER.account)
run("revert_inactive_at_anchor", good, history=at_anchor(book=past), status=1)
past = served.copy()
replace(past.tabs[TAB], expiry=4).save(past, TAB)
run("revert_expired_tab_at_anchor", good, history=at_anchor(book=past), status=1)
past = served.copy()
replace(past.tabs[TAB], provider=CLIENT.account).save(past, TAB)
run("revert_wrong_tab_provider", good, history=at_anchor(book=past), status=1)
run("revert_incompatible_service_profile", good, history=at_anchor(model=OTHER_PROFILE), status=1)
run("revert_historical_budget", good,
    history=at_anchor(caps=Caps(work=market.service_reserve(CHANGED))), status=1)
exact = market.service_reserve(CHANGED) + Work(ZERO).cold + Work(ZERO).prefix(32767)
run("conform_exact_service_budget", good, history=at_anchor(caps=Caps(work=exact)))
run("revert_service_budget_one_unit_short", good,
    history=at_anchor(caps=Caps(work=exact-1)), status=1)
grown_history = at_anchor(model=GROWN)
grown_job = Work(GROWN).cold + Work(GROWN).prefix(32767)
assert grown_job > Work(ZERO).cold + Work(ZERO).prefix(32767)
assert max(market.historical_jobs(Branch(grown_history), redeemed, 7)) == grown_job
run("maximum_reserve_across_distinct_protected_layouts", good, history=grown_history)
before = redeemed.copy()
replace(before.stakes[OLD], amount=market.BOND).save(before, OLD)
run("revert_changed_stake_amount", good, before=before, status=1)
before = redeemed.copy()
# The challenge escrow plus the one-unit fee reserve at B = 1, short by one.
before.accounts[CLIENT.account] = replace(before.accounts[CLIENT.account], balance=1_000_000)
run("revert_separate_escrow_after_fee_reserve", good, before=before, status=1)
run("conform_sponsored_fee_with_same_escrow_balance", good, before=before, sponsor=OWNER)
run("exhaust_before_either_verdict", good, limit=300_000, status=2, available=0)
invalid = dispute(position=2)
trial_tx, trial_wire = signed(redeemed, CLIENT, [invalid], 7)
_, _, _, intrinsic, _ = inclusion(redeemed.copy(), len(trial_wire), decode_signed(trial_wire), NET, 7, 1)
run("exhaust_dispatch_before_bad_position", invalid, limit=intrinsic+999, status=2)
run("revert_position_before_missing_history", invalid, available=0, status=1)
work = Work(ZERO).cold + Work(ZERO).prefix(2)
run("conform_exact_aggregate_headroom", good, available=work)
run("reject_aggregate_one_unit_short", good, available=work-1, failure=1)
run("reject_duplicate_quote_release_at_inclusion", dispute(listed=[R.release, R.release]), failure=2)
run("reject_unsorted_quote_releases_at_inclusion",
    dispute(listed=[S.release, R.release], sorted_quote=False), failure=2)
run("reject_unknown_mode_at_inclusion", dispute(raw_mode=u8(2)), failure=2)
run("reject_bad_nested_signature_width_at_inclusion", dispute(short_sig=True), failure=2)
run("reject_bad_release_version_at_inclusion", dispute(release=u16(3)+R.release[2:]), failure=2)
run("reject_expired_outer_transaction", good, deadline=6, failure=4)
run("reject_wrong_outer_transaction_domain", good, outer_net=FORK, failure=4)
# A 2_000_000-work limit reserves two units at B = 1; one unit is short.
under = redeemed.copy()
under.accounts[CLIENT.account] = replace(under.accounts[CLIENT.account], balance=1)
run("reject_reserve_underfunding_at_inclusion", good, before=under, limit=2_000_000, failure=4)


def outer_wire(core, invalid=False):
    proof = CLIENT.witness(NET, "tx", core)
    return V1 + core + seq([damage(proof) if invalid else proof]) + option(None)


run("reject_bad_outer_witness_at_inclusion", good,
    outer_edit=lambda tx: outer_wire(tx.encode(), invalid=True), failure=4)
run("reject_nonsole_dispute_at_inclusion", good,
    outer_edit=lambda tx: outer_wire(tx.encode()[:-len(good.encode())-2]
                                    + seq([good.encode(), u8(0) + OWNER.account + bytes(32) + u128(1)])
                                    + blob(b"")), failure=2)
run("pending_missing_required_history_before_tx_exhaustion", good, limit=300_000, failure=3)
run("conform_multiple_releases", dispute(listed=[R.release, S.release]))
run("conform_using_new_model_at_actual_release", dispute(release=S.release, output=(1, 1)))
run("revert_every_listed_release_must_be_protected",
    dispute(listed=[R.release, S.release[:50] + bytes(32)]), status=1)

# The anchor has a funded tab and accepts an old stable and a recent release
# in one quote. A later redemption cannot erase either signed obligation.
stable_book = served.copy()
replace(stable_book.tabs[TAB], expiry=6030).save(stable_book, TAB)
mixed = [Historical(h, redeemed, ZERO if h <= 3984 else CHANGED) for h in range(6001)]
index = ReleaseIndex.genesis(Release.decode(mixed[0].release))
for block in mixed[1:]:
    index = index.advance(Release.decode(block.release), open_since=None if block.height == 3984 else 1)
mixed[-1] = replace(mixed[-1], book=stable_book, release_index=index)
mixed = tuple(mixed)
stable_release, recent_release, anchor = mixed[3984], mixed[5990], mixed[6000]
common = dict(anchor=anchor.id, listed=[stable_release.release, recent_release.release], until=6000)
assert market.quote_deadline(Branch(mixed).ancestor(6000),
                             [Release.decode(wire) for wire in sorted(common["listed"])],
                             Release.decode(stable_release.release)) == 6016
conformed = run("mixed_stable_conformity", dispute(release=stable_release.release, **common),
                history=mixed, height=6001, stable=True)
assert conformed.spendable(OWNER.account) == redeemed.spendable(OWNER.account) + market.ESCROW
violated = run("mixed_recent_violation", dispute(release=recent_release.release, **common),
               history=mixed, height=6001, stable=True)
assert OLD not in violated.stakes
run("mixed_recent_expired", dispute(release=recent_release.release, **common),
    history=mixed, height=6007, stable=True, status=1)
run("mixed_stable_last_height", dispute(release=stable_release.release, **common),
    history=mixed, height=6016, stable=True)

Path(__file__).with_name("provider-dispute-parity.nbe").write_bytes(
    seq(blob(model.manifest) for model in MODELS) + seq(blob(raw) for raw in CHANGED.chunks.values())
    + seq(encode_book(book) for book in books) + seq(cases))
