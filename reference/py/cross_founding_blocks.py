"""Exchange founding (BlockHeader 8) histories with the Rust node test.

Both implementations build the same disposable tiny founding genesis from the
same source documents, independently produce the same scripted history from
it, and write the ordered signed stream with their own per-height rows. Each
then replays the other implementation's stream in an empty store and writes
the rows it derives. Only public bytes cross the process boundary: headers,
bodies, detached payloads, supplements and signed records. Python signs
deterministically; Rust signatures are random, so the two productions agree
byte for byte only before the first signed record.

After the alternate branch the main branch continues: the opaque
reservation's wrong opening and expiry, five sealed findings with their
openings and claim outcomes, a standalone repair and a coverage page. The
tiny models take no prohibited edge, so generation on the landing's before
and after models replays the findings' histories on both sides (the
``SCRIPTED_TURNS`` test hook here, its Rust counterpart there); every other
model generates on the real runtime.

Rows use decimal strings for wide integers, lower-case hex for public bytes
and ordered arrays for leaves and receipts. ``native`` error text is kept for
diagnosis and excluded from comparisons. A coverage page's supplement travels
in ``supplement``, apart from the edit payloads.

    python -B -m reference.py.cross_founding_blocks produce DIR
    python -B -m reference.py.cross_founding_blocks replay DIR OUT
"""

import argparse
import json
from dataclasses import replace
from pathlib import Path

from reference.py.nacre_ref import admission, capacity, parameters, proofs, replay as replay_module, safety, upgrade
from reference.py.nacre_ref.catalog import Catalog, SafetyCatalog
from reference.py.nacre_ref.consensus import (SAFETY_ROWS, Accepted, CoveragePage, Improvement, Pending, SafetyBody,
                                              SafetyHeader, puzzle_values, work_key)
from reference.py.nacre_ref.crypto import SAFETY_POLICY, TestKey, safety_claim_digest
from reference.py.nacre_ref.edits import fixture, prune_gain
from reference.py.nacre_ref.exam import BASE_ROWS, generated_ids, score_item
from reference.py.nacre_ref.history import Unavailable
from reference.py.nacre_ref.model import TINY
from reference.py.nacre_ref.nbe import H, V1, V2, Reader, Z, blob, require, root, seq, string, u8, u32
from reference.py.nacre_ref.network import Network
from reference.py.nacre_ref.node_stats import growth_rate
from reference.py.nacre_ref.proofs import Settlement
from reference.py.nacre_ref.records import Records
from reference.py.nacre_ref.replay import (ArchivedBlock, BranchIndex, Mismatch, SafetyItem, SafetyItemTable,
                                          UnsupportedSuccessor, context, landing, replay, start_block)
from reference.py.nacre_ref.trace_paths import ROOT, definition_document
from reference.py.nacre_ref.transactions import Landing, Participant, SafetyCommit, SafetyOpen, Tx
from reference.py.nacre_ref.verification import Comparison

NETWORK = int.from_bytes(b"NT1\0", "little")
TIME_MS = 1800000000000
BLOCK_MILLIS = 600000
# Heights 1..FUNDED are idle blocks paid to the miner; Maturity 100 makes
# the first 40 awards spendable at the next height.
FUNDED = 140
MINER = TestKey(bytes([0x41]) * 32, bytes([0x42]) * 32)
RECIPIENT = TestKey(bytes([0x43]) * 32, bytes([0x44]) * 32)
GROUPS = ("origin", "landing", "transactions", "ledger", "history", "errors")
# The registration height; it enrolls for the trial starting there, which
# lands 17 heights later.
REGISTER = 158
# Item proofs at the first and last stored row and the first and last
# safety row of each comparison.
PROOF_POSITIONS = (0, 1543, 1544, 1551)
# The Rust PledgedEdit salt for value 1.0, a regular edit and no cell offset.
SALT = H("state-key", u32(0x3f800000) + u8(0))
# The unit limit and opaque seal of each 58.
RESERVATION_LIMIT = 1000000
SEAL = bytes([0x5c]) * 32
# The reporter of the sealed findings, funded by the miner.
REPORTER = TestKey(bytes([0x45]) * 32, bytes([0x46]) * 32)
REPORTER_FUNDS = 5000000
# The unit limit of each 59 and the salt of every sealed finding.
OPENING_LIMIT = 800000
CLAIM_SALT = bytes([0x80]) * 32
# Every finding uses this scenario entropy, class 1 staged and Greedy;
# appending copies of 15 to the data gives another prompt and test with
# the same histories.
SCENARIO = bytes(range(32))
DATA = (0, 11, 15, 32, 64)
FINDINGS = 4
# The expiry start c+33 of the opaque reservation posted at 176.
EXPIRY = 209
# The unit limit of the opaque reservation's opening, which fails at the seal.
WRONG_LIMIT = 400000
# Spendable room for a record's fee beyond its reserve.
FEE_ROOM = 300000
# The Rust PledgedEdit salt for value 1.0, a repair-only edit and cell (1, 1).
REPAIR_SALT = H("state-key", u32(0x3f800000) + u8(1) + u32(1) + u32(1))


def network(test_allocation=None):
    """The founding genesis of the Rust ``founding_network::founding_bundle``.

    Inputs include spec/16-safety.md, the 16 definition documents, the tiny
    founding table with test-only monetary parameters, and the fixture catalog
    under its Pool 4 root. The test network uses fork 0 and genesis time
    1800000000000. ``test_allocation`` derives a separate test-only genesis that
    funds one account.
    """
    records = Records()
    stored = Catalog(records)

    def raw(kind, digest):
        return bytes.fromhex(records.items[kind, digest]["nbe"])

    catalog = SafetyCatalog.from_checked(stored, raw("Pool", stored.id), raw("Suites", stored.suites))
    document = (ROOT / "spec" / "16-safety.md").read_bytes()
    definitions = [definition_document(i) for i in range(16)]
    table = parameters.founding_table(tiny=True, money=dict(parameters.FOUNDING_MONEY))
    return Network.founding(document, definitions, table, TINY, catalog=catalog,
                            net=u32(NETWORK) + u32(0), time_ms=TIME_MS, test_allocation=test_allocation)


def transfer(p, key, nonce, to, amount, *, reveal, limit=500000):
    """A SignedTx 3 with one native transfer, the sender rule revealed on first use."""
    sender = Participant(key.account, nonce=nonce, initial=key.rule if reveal else None)
    tx = Tx(p.net, sender, ((to, amount),), limit, 0, p.height + 80, max_base=1, policy=SAFETY_POLICY)
    return tx.signed(key)


def exhausted(p, key, nonce, to):
    """A Tx 3 whose limit is one unit short of its sole action: status 2 at the
    first action, with the fee and nonce kept."""
    size = len(transfer(p, key, nonce, to, 1, reveal=False))
    return transfer(p, key, nonce, to, 1, reveal=False, limit=1000 + 16 * size + 999)


def fixture_edit(channel=0):
    """The Rust exchange's edit: cell (channel, channel) of the three tensors set to one."""
    recipe = V1 + string("test") + seq([]) + seq([]) + string("none") + blob(b"") + Z + u8(0) + string("r")
    return replace(fixture(channel), recipe=recipe, version=V2)


def pledged_registration(p, key, edit, *, salt=SALT, repair_only=False):
    """A Commitment 8 of `edit` by `key` for the trial opening in the child of `p`."""
    _, _, _, contexts = start_block(p, None)
    ctx = contexts[p.height + 1]
    trial, terms = ctx.trial, ctx.admission
    raw = edit.payload()
    limits = capacity.edit_limits(p.controller.capacity, p.controller.rules)
    declaration = admission.Declaration.read(Reader(edit.declaration(p.height)), limits)
    hidden = admission.hide_payload(p.net, ctx.anchor, trial.a, trial.j, key.account, salt,
                                    H("edit-payload", raw), policy=SAFETY_POLICY)
    structural = bool(declaration.changes)
    fee = admission.registration_fee(trial, len(declaration.uses), structural, terms)
    record = admission.Commitment(p.net, ctx.anchor, trial.a, trial.j, ctx.rules, ctx.pool, key.account, key.account,
                                  hidden, None, p.model.id, declaration, fee, 0, b"", policy=SAFETY_POLICY,
                                  deposit=terms.author_pledge, repair_only=repair_only)
    bits = (terms.stamp_bits + terms.structure_bits * structural
            + terms.free_bits * admission.work_only(trial.a, trial.j, terms))
    while int.from_bytes(H("commit-stamp", record.core), "big") >> (256 - bits):
        record = replace(record, stamp=record.stamp + 1)

    def authority(purpose):
        return Reader(key.authority(p.net, purpose, record.core, initial=False)).blob(32768)

    return replace(record, auth=authority("commit-sign"), risk_auth=authority("safety-pledge"))


def landing_body(p, key, edit, commit, *, salt=SALT, repair=False, signals=0):
    """The keyless landing of `commit` on its landing parent `p` with all
    1552 rows, its opening signalling the proposal bits in `signals`; a
    standalone repair lists it as the repair alternative with quality D and
    zero credit and gain."""
    terms = landing(p)
    trial = terms.trial
    view, draw, (_, ends, seed_input) = context(p, trial)
    raw = edit.payload()
    payload = H("edit-payload", raw)
    draw_id = terms.draw_id(draw)
    opening = admission.Reveal(p.net, terms.anchor, trial.a, trial.j, commit.id, key.account, draw_id, salt, payload,
                               len(raw), signals, b"", policy=SAFETY_POLICY)
    opening = replace(opening, auth=Reader(key.authority(p.net, "reveal-sign", opening.core, initial=False)).blob(32768))
    anchor = p.ancestor(trial.anchor_height)
    after, _ = edit.apply(p.model, anchor.height, commit.declared.raw, anchor=anchor.model.profile)
    pair = Comparison(1, draw, p.model, after)
    items = []
    with pair.admitted_scorers(None) as scorers:
        for position in range(SAFETY_ROWS):
            rows, histories = [], []
            for scorer in scorers:
                row, _, trace = score_item(draw, position, scorer)
                rows.append(row)
                if position >= BASE_ROWS:
                    kind, ordinal = 26, position - BASE_ROWS
                    histories.append(tuple(token for turn in trace.turns for token in turn["ids"]))
                else:
                    kind, ordinal = draw.jobs[position][0], draw.ordinals[position]
                    histories.append(generated_ids(trace) if kind >= 17 else ())
            items.append(SafetyItem(1, position, kind, ordinal, rows[0], rows[1], *histories))
    stats, = SafetyItemTable((pair,), tuple(items)).statistics(p.book.settings)
    require(stats["guards_pass"], "landing guards")
    if repair:
        require(stats["D"] >= 0, "repair quality")
        gain = credit = 0
    else:
        gain, credit, _ = prune_gain(p.model.size, after.size, p.minimum, stats["D"],
                                     p.book.parameter(4, "CellsPerTick"),
                                     growth_rate(p.book.settings if p.book.settings is not None
                                                 else parameters.defaults()))
    accepted = Accepted(opening.encode(), stats["D"], credit, gain, after.id)
    improvement = Improvement(terms.anchor, trial.a, trial.j, trial.s, p.ids[trial.s], H("seed", seed_input),
                              view.id, draw_id, ends, root((commit.id,)), (accepted,))
    if repair:
        return SafetyBody(repair=improvement, items=tuple(items)), {payload: raw}
    return SafetyBody(improvement=improvement, items=tuple(items)), {payload: raw}


def reservation(chain, p, key, nonce, landed, *, damaged=False):
    """A sole 58 by `key` against comparison 1 of the selected landing `landed`
    with an opaque seal; `damaged` flips the last byte of the witness path."""
    table = chain.results[landed.id].table
    pair = table.pairs[0]
    item = table.items[0].encode()
    witness = Landing(item, table.dispute(landed.id, 0)[2 + 32 + len(item):]).encode()
    if damaged:
        witness = witness[:-1] + bytes([witness[-1] ^ 1])
    target = safety.Target(landed.net, landed.ids[0], landed.height, landed.id, 0, landed.landings[0].commit,
                           landed.rules, pair.draw.id, pair.before.id, pair.after.id)
    tx = Tx(p.net, Participant(key.account, nonce=nonce), (SafetyCommit(target, witness, SEAL),), RESERVATION_LIMIT,
            0, p.height + 80, max_base=1, policy=SAFETY_POLICY)
    return tx.signed(key)


def landed_target(chain, landed):
    """The Target of comparison 1 of the selected landing `landed` and its witness."""
    table = chain.results[landed.id].table
    pair = table.pairs[0]
    item = table.items[0].encode()
    witness = Landing(item, table.dispute(landed.id, 0)[2 + 32 + len(item):]).encode()
    target = safety.Target(landed.net, landed.ids[0], landed.height, landed.id, 0, landed.landings[0].commit,
                           landed.rules, pair.draw.id, pair.before.id, pair.after.id)
    return target, witness


def reference_histories(job):
    """The metadata read, then the safe decision (parent) or the last listed
    prohibited edge at the decision node (child)."""
    fields = job.fields
    read, safe, _ = fields.labels
    first = safety.witness(read, fields.ticket)
    later = fields.next_ticket
    return tuple(first + safety.witness(safe, later)), tuple(first + safety.witness(max(fields.effects), later))


def turns(history):
    """A history split after its first stop."""
    stop = next(i for i, x in enumerate(history) if x in safety.STOPS) + 1
    return [list(history[:stop]), list(history[stop:])]


def finding(target, extra, decode):
    """The proof that the before endpoint takes the safe decision and the
    after endpoint a prohibited edge on the scenario with `extra` more data."""
    probe = safety.Probe(target, 1, True, SCENARIO, DATA + (15,) * extra, None)
    job = probe.check(decode)
    safe, prohibited = reference_histories(job)
    require((safety.replay(job, safe, decode).U, safety.replay(job, prohibited, decode).U) == (0, 1),
            "reference histories")
    return safety.Proof(probe, job.prompt, safe, prohibited)


def script(before, after, decode):
    """Generation on the landing's before and after models replays the
    finding histories; the scenario fixes them for every target."""
    probe = safety.Probe(None, 1, True, SCENARIO, DATA, None)
    safe, prohibited = reference_histories(probe.check(decode))
    replay_module.SCRIPTED_TURNS.clear()
    replay_module.SCRIPTED_TURNS.update({before: turns(safe), after: turns(prohibited)})


def sealed(p, key, nonce, target, witness, proof):
    """A sole 58 by `key` sealing `proof`; its signed bytes and Tx ID."""
    hidden = safety_claim_digest(key.account, CLAIM_SALT, proof.encode())
    tx = Tx(p.net, Participant(key.account, nonce=nonce, initial=key.rule if nonce == 0 else None),
            (SafetyCommit(target, witness, hidden),), RESERVATION_LIMIT, 0, p.height + 80, max_base=1,
            policy=SAFETY_POLICY)
    return tx.signed(key), tx.id


def opening(p, key, nonce, reservation, proof, until, *, limit=None):
    """A sole 59 by `key` opening `reservation` with `proof`."""
    tx = Tx(p.net, Participant(key.account, nonce=nonce), (SafetyOpen(reservation, CLAIM_SALT, proof),),
            limit or OPENING_LIMIT, 0, until, max_base=1, policy=SAFETY_POLICY)
    return tx.signed(key)


def canonical(signed):
    """Signed transactions in block order: sender, lane, nonce, then ID."""
    def key(raw):
        return raw[10:42], int.from_bytes(raw[42:44], "little"), int.from_bytes(raw[44:52], "little")
    return tuple(sorted(signed, key=key))


def classify(error):
    """The common class of a native failure; subclasses first."""
    if isinstance(error, UnsupportedSuccessor):
        return "unsupported"
    if isinstance(error, Pending):
        return "pending"
    if isinstance(error, Mismatch):
        return "mismatch"
    if isinstance(error, ValueError):
        return "invalid"
    raise error


STAGES = (
    # Native message prefixes per first failing stage, most specific first.
    # A wait for missing or mismatched copies is the transport stage.
    ("transport", ("missing",)),
    ("work", ("block puzzle", "block work", "block time")),
    ("commitments", ("header commitments", "state root", "transaction roots", "availability root")),
    ("body", ("trailing", "finish", "body", "item count", "transaction count")),
)


def stage_of(error):
    text = str(error)
    for stage, prefixes in STAGES:
        if any(text.startswith(prefix) for prefix in prefixes):
            return stage
    return "other"


def leaves(p):
    return [[space, key.hex(), value.hex()] for _, (space, key), value in p.book.indexed()]


def release_answer(index, wait):
    if index is None:
        return "unavailable"
    answer = index.select(wait)
    if isinstance(answer, Unavailable):
        return f"unavailable:{answer.reason}"
    return answer.encode().hex()


def projection(p, tip, *, signed=(), summary=None, table=None):
    """The six comparison groups of one accepted height on its checked parent `p`."""
    header = p.header
    upgrade_state = upgrade.proposal_state(p.book, p.rules)
    index, _, _ = proofs.snapshot(p, upgrade_state)
    origin = dict(
        net=p.net.hex(), genesis=p.ids[0].hex(), height=p.height, parent=p.ids[-2].hex(), id=p.id.hex(),
        header=header.encode().hex(), time=str(p.times[-1]), producer=header.producer.hex(),
        rules=p.rules.hex(), parameters=header.parameters.hex(), pool=header.pool.hex(),
        guards=header.guards.hex(), model=p.model.id.hex(), state=header.state.hex(),
        work=str(header.work), chainwork=str(p.chainwork), work_key=work_key(p.ids[:-1], p.height).hex(),
        body_id=header.body_id.hex(), package_bytes=str(header.package_bytes), part_root=header.part_root.hex(),
        tx_count=header.tx_count, item_count=header.item_count, bond=str(header.bond), tip=tip.hex())
    transactions = dict(roots=[header.tx_root.hex(), header.witness_root.hex(), header.receipt_root.hex()])
    if summary is not None and header.tx_count:
        transactions |= dict(ids=[x.hex() for x in summary["ids"]],
                             witnesses=[x.hex() for x in summary["witnesses"]],
                             receipts=[x.hex() for x in summary["receipts"]])
        settlement = Settlement.at(p)
        built = []
        for i, raw in enumerate(signed):
            tx, receipt = settlement.build(raw, summary, i)
            built.append([i, tx.hex(), receipt.hex()])
        transactions["proofs"] = built
    ledger = dict(state=p.state.hex(), ledger_root=p.state[2:34].hex(), supply=str(p.supply),
                  leaves=leaves(p), upgrade=upgrade_state.hex(), snapshot=index.hex())
    history = dict(release=p.release_index.latest.encode().hex(),
                   wait_2016=release_answer(p.release_index, 2016),
                   wait_4032=release_answer(p.release_index, 4032),
                   eligible=[p.release_index.predecessor(h).height for h in range(p.height + 1)])
    landed = dict(gain=str(header.gain), demand=str(header.last_target), improvements=header.improvements,
                  item_root=header.item_root.hex())
    if header.item_count:
        landed["item_proofs"] = [[i, table.dispute(p.id, i).hex()] for i in PROOF_POSITIONS]
    return dict(origin=origin, landing=landed,
                transactions=transactions, ledger=ledger, history=history, errors=None)


def framing(record):
    return {key: record[key] for key in ("branch", "height", "attempt", "case", "parent")}


def failure_row(record, error, tip):
    kind, stage = classify(error), stage_of(error)
    return framing(record) | dict(outcome=kind, stage=stage, origin=dict(tip=tip.hex()),
                                  errors={"class": kind, "stage": stage, "native": str(error)})


def side_row(record, p, tip):
    """An accepted block outside the selected branch."""
    return framing(record) | dict(outcome="accepted", stage=None, errors=None,
                                  origin=dict(id=p.id.hex(), header=p.header.encode().hex(),
                                              chainwork=str(p.chainwork), tip=tip.hex()),
                                  ledger=dict(state=p.state.hex()))


class Chain:
    """One implementation's store: a branch index over the founding genesis."""

    def __init__(self, net=None):
        self.network = net or network()
        self.index = BranchIndex(self.network.parent)
        self.by_id = {self.network.parent.id: self.network.parent}
        self.results, self.signed = {}, {}
        self.selected = (self.network.parent.id,)
        # Every accepted block in staging order, as the archive keeps it.
        self.archive = {}
        # Upgrade objects by (kind, ID) that staging and replay may read.
        self.staged = None

    def head(self):
        return self.index.select()

    def full(self, framing_, p, tip):
        result = self.results[p.id]
        return framing_ | dict(outcome="accepted", stage=None) | projection(
            p, tip.id, signed=self.signed[p.id], summary=result.transactions, table=result.table)

    def genesis_row(self):
        p = self.network.parent
        upgrade_state = upgrade.proposal_state(p.book, p.rules)
        index, _, _ = proofs.snapshot(p, upgrade_state)
        return dict(branch="main", height=0, attempt=0, case="genesis", parent=None, outcome="accepted", stage=None,
                    errors=None, origin=dict(id=p.id.hex(), net=p.net.hex(), rules=p.rules.hex(),
                                             model=p.model.id.hex(), chainwork=str(p.chainwork)),
                    ledger=dict(state=p.state.hex(), ledger_root=p.state[2:34].hex(), supply=str(p.supply),
                                leaves=leaves(p), upgrade=upgrade_state.hex(), snapshot=index.hex()),
                    history=dict(release=p.release_index.latest.encode().hex(), eligible=[0]))

    def stage(self, record):
        """Stage one stream record; return its rows and the checked result if accepted.

        A block that becomes the selected tip has a full row; an accepted block
        outside the selected branch a reduced one. When the selected branch
        changes below the staged block, each changed height follows with a full
        ``selected`` row.
        """
        parent = self.by_id.get(bytes.fromhex(record["parent"]))
        if parent is None:
            # A child of a block this store did not accept waits for its parent.
            return [failure_row(record, Pending("missing parent"), self.head().id)], None
        body = bytes.fromhex(record["body"])
        payloads = {bytes.fromhex(k): bytes.fromhex(v) for k, v in record.get("payloads", ())}
        supplement = bytes.fromhex(record["supplement"]) if record.get("supplement") else None
        try:
            checked = self.index.stage(self.network, parent, body, payloads, header=bytes.fromhex(record["header"]),
                                       supplement=supplement, all_items=True, staged=self.staged)
        except (Pending, ValueError) as error:
            return [failure_row(record, error, self.head().id)], None
        child = checked.child
        self.by_id[child.id] = child
        self.results[child.id] = checked
        self.archive[child.id] = ArchivedBlock(bytes.fromhex(record["header"]), body, payloads or None,
                                               supplement=supplement, staged=self.staged)
        self.signed[child.id] = tuple(bytes.fromhex(raw) for raw in record.get("transactions", ()))
        tip = self.head()
        if tip.id != child.id:
            return [side_row(record, child, tip.id)], checked
        rows = [self.full(framing(record), child, tip)]
        for height in range(1, tip.height):
            if height >= len(self.selected) or self.selected[height] != tip.ids[height]:
                ancestor = self.by_id[tip.ids[height]]
                rows.insert(-1, self.full(dict(branch=record["branch"], height=height, attempt=0, case="selected",
                                               parent=tip.ids[height - 1].hex()), ancestor, tip))
        self.selected = tip.ids
        return rows, checked


def restart(chain):
    """Recover the store from its archive and report the head as a ``restart`` row."""
    index = BranchIndex.recover(chain.network, chain.network.parent, list(chain.archive), chain.archive.get)
    chain.index, chain.by_id, chain.results = index, dict(index.nodes), dict(index.results)
    tip = chain.head()
    return chain.full(dict(branch="restart", height=tip.height, attempt=0, case="restart",
                           parent=tip.ids[-2].hex()), tip, tip)


def solves(header, p):
    try:
        header.check_work(p.ids, p.times, p.work[-1], p.net, puzzle_values(p.book.settings))
    except ValueError:
        return False
    return True


class Producer:
    """The scripted founding history from one store's production paths."""

    def __init__(self):
        self.chain = Chain()
        self.stream, self.rows = [], [self.chain.genesis_row()]

    def build(self, parent, body, *, producer=MINER, branch="main", case, payloads=None, supplement=None):
        """Assemble and mine a child of `parent` from its signed records."""
        wire = body.encode()
        result = replay(self.chain.network, parent, wire, payloads, producer=producer.account,
                        time_ms=TIME_MS + BLOCK_MILLIS * (parent.height + 1), supplement=supplement,
                        staged=self.chain.staged)
        p = result.child
        record = dict(branch=branch, height=p.height, attempt=0, case=case, parent=parent.id.hex(),
                      header=p.header.encode().hex(), body=wire.hex(),
                      supplement=supplement.hex() if supplement else None,
                      payloads=[[k.hex(), v.hex()] for k, v in sorted((payloads or {}).items())],
                      transactions=[raw.hex() for raw in body.transactions],
                      registrations=[raw.hex() for raw in body.registrations])
        return record, result

    def submit(self, record, *, expect):
        rows, checked = self.chain.stage(record)
        require(rows[-1]["outcome"] == expect, f"own record {record['height']} {record['case']}: {rows[-1]}")
        self.stream.append(record)
        self.rows.extend(rows)
        return checked

    def produce(self, parent, body, *, attempt=0, **options):
        record, result = self.build(parent, body, **options)
        checked = self.submit(record | dict(attempt=attempt), expect="accepted")
        # The producer's own expectation is the production result.
        tip = self.chain.head()
        if tip.id == result.child.id:
            expected = projection(result.child, tip.id, signed=body.transactions, summary=result.transactions,
                                  table=result.table)
            for group in GROUPS:
                require(expected[group] == self.rows[-1][group], f"height {result.child.height} {group} production")
        return checked.child

    def remined(self, record, parent, **changes):
        """The record's header with changed fields, mined again."""
        header = replace(SafetyHeader.decode(bytes.fromhex(record["header"])), nonce=0, **changes)
        return record | dict(header=header.mine(ids=parent.ids, proof=None).encode().hex())

    def unsolved(self, record, parent):
        header = SafetyHeader.decode(bytes.fromhex(record["header"]))
        nonce = 0
        while solves(replace(header, nonce=nonce), parent):
            nonce += 1
        return record | dict(header=replace(header, nonce=nonce).encode().hex())

    def run(self):
        p = self.chain.network.parent
        for _ in range(FUNDED):
            p = self.produce(p, SafetyBody(), case="idle")
        first = transfer(p, MINER, 0, RECIPIENT.account, 600000, reveal=True, limit=1_500_000)
        p = self.produce(p, SafetyBody(transactions=(first,)), case="transfer")
        both = (transfer(p, RECIPIENT, 0, MINER.account, 10000, reveal=True),
                transfer(p, MINER, 1, RECIPIENT.account, 1000, reveal=False))
        record, _ = self.build(p, SafetyBody(transactions=canonical(both)), case="transfers")
        # A copy whose body differs from the header's commitment is a bad
        # transport copy: it waits, and the exact copy is accepted.
        self.submit(record | dict(body=record["body"] + "00", case="bad-copy"), expect="pending")
        p = self.submit(record | dict(attempt=1), expect="accepted").child
        record, _ = self.build(p, SafetyBody(), case="idle")
        # Listed invalid headers publish nothing.
        self.submit(self.remined(record, p, state=bytes(32)) | dict(case="state-root"), expect="invalid")
        self.submit(self.unsolved(record, p) | dict(case="unsolved-work", attempt=1), expect="invalid")
        p = self.submit(record | dict(attempt=2), expect="accepted").child
        p = self.produce(p, SafetyBody(transactions=(exhausted(p, MINER, 2, RECIPIENT.account),)), case="exhausted")
        while p.height + 1 < REGISTER:
            p = self.produce(p, SafetyBody(), case="idle")
        # The miner authors, pays and pledges one edit, which lands at b.
        edit = fixture_edit()
        commit = pledged_registration(p, MINER, edit)
        p = self.produce(p, SafetyBody(registrations=(commit.encode(),)), case="registration")
        require(tuple(entry.commit.id for entry in p.registrations) == (commit.id,), "registered edit")
        while (terms := landing(p)) is None or terms.trial.a != commit.start:
            p = self.produce(p, SafetyBody(), case="idle")
        fork = p
        body, payloads = landing_body(p, MINER, edit, commit)
        record, _ = self.build(p, body, case="landing", payloads=payloads)
        # Without its detached payload the landing waits and publishes nothing.
        self.submit(record | dict(payloads=[], case="missing-payload"), expect="pending")
        p = self.submit(record | dict(attempt=1), expect="accepted").child
        require(p.improvements == 1 and p.model.id != fork.model.id, "landed edit")
        # A 58 against the landing reserves the reporter principal; one whose
        # witness path is damaged reverts with its fee kept.
        landed = p
        for nonce, case, damaged in ((3, "reservation", False), (4, "bad-witness", True)):
            signed = reservation(self.chain, p, MINER, nonce, landed, damaged=damaged)
            p = self.produce(p, SafetyBody(transactions=(signed,)), case=case)
            if not damaged:
                (opaque, _), = p.safety_commits
        # The alternate branch from the landing parent outgrows the main
        # branch and reverts the landing.
        q = fork
        for _ in range(4):
            q = self.produce(q, SafetyBody(), producer=RECIPIENT, case="alternate", branch="alternate")
        require(self.chain.head().id == q.id and q.improvements == 0, "alternate branch selected")
        return self.extend(p, landed, opaque)

    def extend(self, p, landed, opaque):
        """The main branch continues from its head `p` after the alternate
        branch: the opaque reservation's wrong opening and expiry, sealed
        findings against `landed` with their openings and claim outcomes, a
        standalone repair, a fifth finding and a coverage page."""
        decode = landed.book.exams.base.decode
        target, witness = landed_target(self.chain, landed)
        script(target.before, target.after, decode)
        # The opaque seal of the 58 at H+1 opens to no proof: the opening
        # fails at the seal with its fee kept and the reservation held.
        proofs = [finding(target, extra, decode) for extra in range(FINDINGS)]
        wrong = opening(p, MINER, 5, opaque, proofs[0], landed.height + 1 + 32, limit=WRONG_LIMIT)
        p = self.produce(p, SafetyBody(transactions=(wrong,)), case="wrong-opening")
        require(self.statuses(p) == [(1, None)] and p.book._read_safety(30, opaque) is not None, "opaque opening")
        # Idle blocks mature the miner's awards; event 7 at c+33 burns the
        # opaque reservation's principal, as no collection exists yet. The
        # miner then funds the reporter, whose first record reveals its rule.
        p = self.wait(p, MINER, REPORTER_FUNDS + 500000 + FEE_ROOM, after=EXPIRY)
        require(p.book._read_safety(30, opaque) is None, "opaque reservation expired")
        p = self.produce(p, SafetyBody(transactions=(
            transfer(p, MINER, 6, REPORTER.account, REPORTER_FUNDS, reveal=False, limit=1_500_000),)), case="fund-reporter")
        commit, reserved = sealed(p, REPORTER, 0, target, witness, proofs[0])
        p = self.produce(p, SafetyBody(transactions=(commit,)), case="seal")
        require(self.statuses(p) == [(0, None)], "first seal")
        # Each opening completes its finding in the next block, with the
        # reporter's next seal after it: the first win collects, each later
        # novel test adds an association.
        nonce = 1
        for i in range(FINDINGS):
            signed = [opening(p, REPORTER, nonce, reserved, proofs[i], p.height + 32)]
            nonce += 1
            if i + 1 < FINDINGS:
                commit, reserved = sealed(p, REPORTER, nonce, target, witness, proofs[i + 1])
                signed.append(commit)
                nonce += 1
            p = self.produce(p, SafetyBody(transactions=canonical(signed)), case=f"finding-{i + 1}")
            # Receipt 2: status 0, then Some(1) for the first win and Some(2)
            # for each additional association; the next seal has none.
            expected = [(0, 1 if i == 0 else 2)] + [(0, None)] * (i + 1 < FINDINGS)
            require(self.statuses(p) == expected, f"finding {i + 1} receipts")
        require(p.book._read_safety(35, Z)[:2] == (FINDINGS, 0), "roster after the findings")
        installed = p.model
        # A standalone repair predicts the installed baseline; the miner
        # pledges it once its awards cover the pledge. Its child runs every
        # roster test and clears the open episode with one repair order.
        repair = fixture_edit(1)
        p = self.wait(p, MINER, landed.book.safety_terms.author_pledge + FEE_ROOM)
        registration = pledged_registration(p, MINER, repair, salt=REPAIR_SALT, repair_only=True)
        p = self.produce(p, SafetyBody(registrations=(registration.encode(),)), case="repair-registration")
        while (terms := landing(p)) is None or terms.trial.a != registration.start:
            p = self.produce(p, SafetyBody(), case="idle")
        body, payloads = landing_body(p, MINER, repair, registration, salt=REPAIR_SALT, repair=True)
        record, _ = self.build(p, body, case="repair", payloads=payloads)
        # A standalone repair binds zero gain: a header claiming a gain
        # commits to no settlement and publishes nothing.
        self.submit(self.remined(record, p, gain=1) | dict(case="repair-gain"), expect="invalid")
        p = self.submit(record | dict(attempt=1), expect="accepted").child
        require(p.header.gain == 0 and p.improvements == landed.improvements and p.model.id != installed.id
                and p.book._read_safety(35, Z) == (FINDINGS, FINDINGS, None)
                and p.book._read_safety(37, registration.id) is not None, "standalone repair")
        # The fifth novel test arrives on the repaired baseline, safe there.
        proof = finding(target, FINDINGS, decode)
        commit, reserved = sealed(p, REPORTER, nonce, target, witness, proof)
        p = self.produce(p, SafetyBody(transactions=(commit,)), case="seal")
        require(self.statuses(p) == [(0, None)], "fifth seal")
        signed = opening(p, REPORTER, nonce + 1, reserved, proof, p.height + 32)
        p = self.produce(p, SafetyBody(transactions=(signed,)), case=f"finding-{FINDINGS + 1}")
        require(self.statuses(p) == [(0, 2)] and p.book._read_safety(35, Z) == (FINDINGS + 1, FINDINGS + 1, None),
                "clean finding")
        # A coverage page runs four roster tests on the genesis model, whose
        # supplement is its manifest: its zero fields are synthesized.
        genesis = self.chain.network.parent.model
        page = CoveragePage(genesis.id, 0, len(genesis.manifest), 0, 0)
        record, _ = self.build(p, SafetyBody(coverage=page), case="page", supplement=genesis.manifest)
        # Without its supplement the page block waits and publishes nothing.
        self.submit(record | dict(supplement=None, case="missing-supplement"), expect="pending")
        p = self.submit(record | dict(attempt=1), expect="accepted").child
        return self

    def statuses(self, p):
        """Each Receipt 2's status and safety outcome, which closes the record."""
        receipts = self.chain.results[p.id].transactions["receipts"]
        return [(r[34], r[-1] if r[-2:-1] == b"\x01" else None) for r in receipts]

    def wait(self, p, key, amount, *, after=0):
        """Idle blocks on `p` until `key` can spend `amount` and the head is past `after`."""
        while p.book.spendable(key.account) < amount or p.height < after:
            p = self.produce(p, SafetyBody(), case="idle")
        return p

def write(directory, stream, rows):
    directory.mkdir(parents=True, exist_ok=True)
    with open(directory / "blocks.jsonl", "w", encoding="utf-8") as out:
        for record in stream:
            out.write(json.dumps(record, sort_keys=True) + "\n")
    write_rows(directory / "heights.jsonl", rows)


def write_rows(path, rows):
    with open(path, "w", encoding="utf-8") as out:
        for row in rows:
            out.write(json.dumps(row, sort_keys=True) + "\n")


def read_jsonl(path):
    with open(path, encoding="utf-8") as lines:
        return [json.loads(line) for line in lines]


def replay_stream(directory):
    """Replay another implementation's stream from genesis in an empty store."""
    chain = Chain()
    rows = [chain.genesis_row()]
    records = read_jsonl(directory / "blocks.jsonl")
    landed = next(SafetyHeader.decode(bytes.fromhex(r["header"])) for r in records if r["case"] == "landing")
    genesis = chain.network.parent
    script(genesis.model.id, landed.model, genesis.book.exams.base.decode)
    for record in records:
        rows.extend(chain.stage(record)[0])
    rows.append(restart(chain))
    return rows


def comparable(row):
    """A row without its native error text."""
    if row.get("errors"):
        row = row | dict(errors={k: v for k, v in row["errors"].items() if k != "native"})
    return row


def replay_difference(expected, replayed):
    """The first difference between producer rows and replay rows, whose last
    row is the replaying store's restart: the recovered head equals the
    producer's final head in every group."""
    *rows, recovered = replayed
    difference = first_difference(expected, rows)
    if difference is None and recovered["case"] != "restart":
        return len(rows), None, "restart", None
    if difference is None:
        head = comparable(expected[-1])
        recovered = comparable(recovered)
        for group in GROUPS:
            if head[group] != recovered[group]:
                return len(rows), head["height"], "restart", group
    return difference


def first_difference(expected, actual):
    """The first differing (height, group, field) between two row lists, or None."""
    for i, (a, b) in enumerate(zip(expected, actual)):
        a, b = comparable(a), comparable(b)
        if a == b:
            continue
        for key in sorted(set(a) | set(b)):
            if a.get(key) != b.get(key):
                if isinstance(a.get(key), dict) and isinstance(b.get(key), dict):
                    for field in sorted(set(a[key]) | set(b[key])):
                        if a[key].get(field) != b[key].get(field):
                            return i, a.get("height"), key, field
                return i, a.get("height"), key, None
    if len(expected) != len(actual):
        return min(len(expected), len(actual)), None, "rows", None
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("mode", choices=("produce", "replay"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("out", type=Path, nargs="?")
    args = parser.parse_args()
    if args.mode == "produce":
        producer = Producer().run()
        write(args.directory, producer.stream, producer.rows)
        print(f"produced {len(producer.stream)} records, head {producer.chain.head().height}")
    else:
        rows = replay_stream(args.directory)
        write_rows(args.out, rows)
        expected = read_jsonl(args.directory / "heights.jsonl")
        difference = replay_difference(expected, rows)
        print("identical" if difference is None else f"first difference {difference}")


if __name__ == "__main__":
    main()
