"""Regenerate the Rust and Python bounty parity fixture from the repository root."""
from dataclasses import replace
from itertools import count
from pathlib import Path
from types import SimpleNamespace

from reference.py.nacre_ref import admission, capacity
from reference.py.nacre_ref.bounties import BountyOpen, BountyReveal
from reference.py.nacre_ref.consensus import NET, stamped, window
from reference.py.nacre_ref.edits import fixture
from reference.py.nacre_ref.fees import base_fee
from reference.py.nacre_ref.ledger import Account, Ledger
from reference.py.nacre_ref.nbe import H, Reader, V2, Z, blob, root, seq, u8, u16, u32, u128
from reference.py.nacre_ref.network import Network
from reference.py.nacre_ref.scorer import Work
from reference.py.nacre_ref.transactions import Participant, Tx, settle

net = Network()
a, b, _ = net.keys.values()
anchor = bytes([93]) * 32
seed = bytes([44]) * 32
settings = net.parent.book.settings
trial = window(0, 19, settings)
assert (trial.a, trial.b) == (19, 36)
model = net.parent.model
ceiling = 4 * Work(model).bounty_reserve()
jobs = (((0,) * 129, 1),)
test = BountyReveal(Z, jobs)
before = Ledger({key.account: Account(20_000_000, auth=key.rule) for key in (a, b)})
before.settings = settings
terms = BountyOpen(400_000, H("bounty-test", test.test()), ceiling, 1, 36, 40)


def open_bounty(terms, height):
    tx = Tx(NET, Participant(a.account), (terms,), 800_000, 0, height)
    wire = tx.signed(a)
    after, result = settle(before, [wire], NET, height)
    return tx, wire, after, result


def settlement_vector(book, tx, key, height, status):
    wire = tx.signed(key)
    after, result = settle(book, [wire], NET, height)
    assert result["bills"][0]["status"] == status and result["work"] == 0
    return after, wire, (blob(wire) + blob(result["receipts"][0]) + after.committed_root())


# Check the review's empty publication at 519 and both deadline boundaries with L=20.
only_a = Ledger({a.account: Account(20_000_000, auth=a.rule)})
only_a.settings = settings
empty = BountyReveal(Z, ())
assert empty.test() == bytes.fromhex("010000")
empty_terms = replace(terms, commitment=H("bounty-test", empty.test()), until=518, reveal_by=534)
empty_open = Tx(NET, Participant(a.account), (empty_terms,), 500_000, 0, 500)
empty_book, _, opening_vector = settlement_vector(only_a, empty_open, a, 500, 0)
empty_id, = empty_book.bounties
empty_reveal = Tx(NET, Participant(a.account, nonce=1), (BountyReveal(empty_id, ()),), 500_000, 0, 519)
empty_after, empty_wire, empty_vector = settlement_vector(empty_book, empty_reveal, a, 519, 1)
assert empty_after.bounties[empty_id] == empty_book.bounties[empty_id]
assert empty_after.accounts[a.account].lanes[0] == 2
assert empty_book.spendable(a.account) - empty_after.spendable(a.account) == base_fee(1, 2000 + 16 * len(empty_wire))

long_trial = only_a.copy()
trial_blocks = 6, "TrialBlocks"
long_trial.settings = {**settings, trial_blocks: (20, *settings[trial_blocks][1:])}
long_trial_vectors = []
for action, status in ((empty_terms, 1), (replace(empty_terms, until=520, reveal_by=536), 0)):
    tx = Tx(NET, Participant(a.account), (action,), 500_000, 0, 500)
    after, _, vector = settlement_vector(long_trial, tx, a, 500, status)
    assert bool(after.bounties) == (status == 0)
    long_trial_vectors.append(vector)


_, early_wire, early_book, early = open_bounty(replace(terms, until=28, reveal_by=30), 18)
assert early["bills"][0]["status"] == 1 and not early_book.bounties
opening, opening_wire, snapshot, opened = open_bounty(terms, 18)
assert opened["bills"][0]["status"] == 0
bounty_id = H("object-id", opening.id + u16(0) + u32(0) + u8(7))
frozen = capacity.Capacity()
limits = capacity.edit_limits(frozen)
context = admission.TrialContext(trial, NET, anchor, net.rules, net.pool, frozen, snapshot,
                                 admission.AdmissionRules(stamp_bits=snapshot.parameter(6, "StampBits"),
                                                          free_bits=snapshot.parameter(6, "FreeBits")))
authority = admission.RegistrationState(snapshot.accounts, snapshot.sessions)
registrations = []
for i, key in enumerate((a, b)):
    edit = replace(fixture(i), version=V2)
    payload = edit.payload()
    payload_id = H("edit-payload", payload)
    salt = Z
    hidden = admission.hide_payload(NET, anchor, trial.a, trial.j, key.account, salt, payload_id)
    declared = admission.Declaration.read(Reader(edit.declaration(trial.a - 1)), limits)
    draft = admission.Commitment(NET, anchor, trial.a, trial.j, net.rules, net.pool,
                                 key.account, key.account, hidden, bounty_id, None, declared, 0, 0, b"")
    for nonce in count():
        draft = replace(draft, stamp=nonce)
        if stamped(draft.core, free=True):
            break
    signed = replace(draft, auth=Reader(key.authority(NET, "commit-sign", draft.core,
                                                     initial=False)).blob(32768))
    reveal = admission.Reveal(NET, anchor, trial.a, trial.j, signed.id, key.account, seed, salt,
                              payload_id, len(payload), 0, b"")
    reveal = replace(reveal, auth=Reader(key.authority(NET, "reveal-sign", reveal.core,
                                                      initial=False)).blob(32768))
    registrations.append((signed, reveal, edit, payload))


def enroll(snapshot):
    def bounty(book, key, height):
        contract = book.bounties.get(key)
        return contract is not None and height <= contract.terms.until

    return admission.enroll(
        trial.a, [signed for signed, _, _, _ in registrations], {trial.a: replace(context, snapshot=snapshot)},
        authority, preflight=lambda d, _: admission.preflight_declaration(
            d, model.profile, trial.a - 1, limits, lambda _: None), bounty=bounty,
    )


enrolled = enroll(snapshot)
assert len(enrolled.registered) == 2 and not enrolled.skipped
misses = enroll(before)
assert not misses.registered and len(misses.skipped) == 2
picked = sorted(enrolled.registered, key=lambda row: admission.priority(row, seed))
tagged = snapshot.copy()
tag_roots = []
models = [model]
for i, row in enumerate(picked):
    signed, reveal, edit, payload = next(entry for entry in registrations if entry[0] == row.commit)
    admission.check_opening(reveal, row, seed, seed, payload, signed.declared.raw,
                            enrolled.state, trial.b)
    after, _ = edit.apply(models[-1], trial.a - 1, signed.declared.raw, anchor=model.profile)
    pair = SimpleNamespace(before=models[-1], after=after)
    models.append(after)
    tagged.bounties[bounty_id].tag(tagged, trial.b, i, (signed.id, signed.author, 1, bounty_id),
                                  pair, net.rules,
                                  snapshot.parameter(6, "ScoreUnit"))
    tag_roots.append(tagged.committed_root())
    if i == 0:
        single = tagged.copy()


def reveal_vector(book, limit, status, work):
    tx = Tx(NET, Participant(b.account), (BountyReveal(bounty_id, jobs),), limit, 0, 37)
    wire = tx.signed(b)
    scored, result = settle(book, [wire], NET, 37)
    assert result["bills"][0]["status"] == status and result["work"] == work
    return blob(wire) + blob(result["receipts"][0]) + u128(result["work"]) + scored.committed_root()


probe = Tx(NET, Participant(b.account), (BountyReveal(bounty_id, jobs),), 800_000, 0, 37)
dispatch_limit = 2000 + 16 * len(probe.signed(b))
assert len({m.id for m in models}) == 3
work = [Work(m).cold + Work(m).prefix(129) for m in models]
pair_work = work[0] + work[1]
low_limit = replace(probe, limit=dispatch_limit)
try:
    settle(single, [low_limit.signed(b)], NET, 37, available_work=pair_work - 1)
except ValueError as error:
    assert str(error) == "08 §6.2 bounty work"
else:
    raise AssertionError("publication fits the transaction dispatch but exceeds the block work")
reveals = (
    reveal_vector(single, 800_000, 0, pair_work),
    reveal_vector(single, dispatch_limit, 2, pair_work),
    reveal_vector(single, dispatch_limit - 1, 2, 0),
    reveal_vector(tagged, 800_000, 0, pair_work + work[1] + work[2]),
)
leaves = [blob(u8(space) + ident) + blob(value) for _, (space, ident), value in before.indexed()]
ordered = {signed.id: (signed.encode(), reveal.encode(), payload)
           for signed, reveal, _, payload in registrations}
records = [b"".join(map(blob, ordered[row.commit.id])) for row in picked]
data = (blob(opening_vector + empty_vector) + blob(b"".join(long_trial_vectors))
        + seq(leaves) + u128(before.total) + before.committed_root() + anchor + seed + bounty_id
        + blob(early_wire) + blob(early["receipts"][0]) + early_book.committed_root()
        + blob(opening_wire) + blob(opened["receipts"][0]) + snapshot.committed_root()
        + root(row.commit.id for row in picked) + root([]) + seq(records)
        + b"".join(tag_roots) + u128(ceiling) + b"".join(m.id for m in models) + b"".join(reveals))
Path(__file__).with_name("bounty-parity.nbe").write_bytes(data)
