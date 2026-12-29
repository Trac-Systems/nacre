"""Exchange one safety proposal and its activation with the Rust node test.

A separate disposable exchange beside ``cross_founding_blocks``: both
implementations independently produce the same scripted history of one
Migration proposal and replay each other's stream, comparing rows at every
height and ending with a restart row. The history is the posting at height 1,
its refusals (a second posting of the same proposal; a later proposal posted
one unit short of its fee reservation, storage deposit and principal, then
with the exact amount), one vote in the full window [2017, 4033), lock-in at
4033 with the later proposal superseded, the scheduled migration at 6049 and
one block under the successor rules (10 §§2.2-4 and 6, 16 Landing).

Test-only genesis: the founding genesis of ``cross_founding_blocks`` plus one
disposable allocation to FUNDER, the only source of the 10000000000-unit
principal. A founding genesis holds no balance (16 Founding catalog), so this
genesis is a separate test definition; no production definition, table or
amount changes. Rust derives the same genesis from the same definition.

Test-only work: both sides replace RandomX with the header digest of the Rust
``work::test_work`` (``test_work`` below), so the full 2016-block windows stay
cheap; ``cross_founding_blocks`` keeps RandomX.

Rows are those of ``cross_founding_blocks`` except that every full row carries
its ledger stream as the changes from its parent's row (``changes``, a
removed leaf as null) and its eligible heights as inclusive ranges. A record
that first lists a proposal carries the upgrade objects it stages in
``objects`` as [kind, ID, bytes].

    python -B -m reference.py.cross_founding_proposals produce DIR
    python -B -m reference.py.cross_founding_proposals replay DIR OUT
"""

import argparse
import os
import struct
from contextlib import contextmanager
from pathlib import Path

from reference.py.cross_founding_blocks import (GROUPS, Chain, Producer, fixture_edit, landing_body, network,
                                                pledged_registration, projection, read_jsonl, replay_difference,
                                                restart, transfer, write, write_rows)
from reference.py.nacre_ref import consensus, parameters, upgrade
from reference.py.nacre_ref import replay as replay_module
from reference.py.nacre_ref.consensus import SAFETY_ROWS, SafetyBody, SafetyHeader
from reference.py.nacre_ref.exam import BASE_ROWS, generated_ids, score_item
from reference.py.nacre_ref.fees import base_fee
from reference.py.nacre_ref.replay import SafetyItem, SafetyItemTable, checked_activation, domain, landing, migration_outcome
from reference.py.nacre_ref.crypto import SAFETY_POLICY, TestKey
from reference.py.nacre_ref.model import PINS, TINY, Model
from reference.py.nacre_ref.nbe import H, V1, blob, option, require, root, seq, string, u8, u32, u64
from reference.py.nacre_ref.trace_paths import ROOT
from reference.py.nacre_ref.transactions import Participant, Tx

# The funded test account and the account whose posting is one unit short.
FUNDER = TestKey(bytes([0x47]) * 32, bytes([0x48]) * 32)
SHORT = TestKey(bytes([0x49]) * 32, bytes([0x4a]) * 32)
# The disposable test allocation: two proposal principals and their fees.
ALLOCATION = 30000000000
# The unit limit of every posting and transfer.
LIMIT = 500000
# The first posting at height 1 votes in [2017, 4033), locks at 4033 and
# activates at 6049; the later posting starts at 4033 and is superseded.
START, LOCK, ACTIVATION = 2017, 4033, 6049
# The vote's registration height: its trial lands 17 heights later.
REGISTER = 2020
TOKENIZER_FILES = ("tokenizer.json", "tokenizer_config.json", "chat_template.jinja")
# The tensors whose first value the candidate sets to one: the unit cells the
# vote's fixture edit lands (embedding, final norm and output head) and one
# value of the first MLP down projection, whose input is zero.
CANDIDATE_CELLS = ("embed_tokens.weight", "norm.weight", "lm_head.weight", "layers.0.mlp.down_proj.weight")


@contextmanager
def test_work():
    """The test-only work digest of the Rust ``work::test_work``:
    H("block-header", key || header) in place of the RandomX output."""
    prior = consensus._randomx_work_hash
    consensus._randomx_work_hash = lambda key, header: H("block-header", key + header)
    try:
        yield
    finally:
        consensus._randomx_work_hash = prior


@contextmanager
def unscripted():
    """Generation on the real runtime: the main exchange's per-model scripts
    name the same landed model, so they are set aside meanwhile."""
    saved = dict(replay_module.SCRIPTED_TURNS)
    replay_module.SCRIPTED_TURNS.clear()
    try:
        yield
    finally:
        replay_module.SCRIPTED_TURNS.clear()
        replay_module.SCRIPTED_TURNS.update(saved)


def funded_network():
    return network(test_allocation=(FUNDER.account, ALLOCATION))


def tokenizer_files():
    """The three pinned tokenizer files under kind 35, as the posting's typed closure reads them."""
    directory = Path(os.environ.get("NACRE_TEXT_TOKENIZER_DIR") or ROOT / ".local" / "inputs" / "tokenizer")
    files = {}
    for (length, digest), name in zip(PINS, TOKENIZER_FILES, strict=True):
        raw = (directory / name).read_bytes()
        require(len(raw) == length, "tokenizer file length")
        files[35, bytes.fromhex(digest)] = raw
    return files


def successor_table():
    """The successor table: one CommitBase unit above the founding table."""
    settings = parameters.founding_settings(tiny=True, money=dict(parameters.FOUNDING_MONEY))
    value, low, high, unit = settings[7, "CommitBase"]
    settings[7, "CommitBase"] = (value + 1, low, high, unit)
    parameters.validate(settings)
    return V1 + seq(parameters.encoded_rows(settings), 8192)


def candidate():
    """The candidate of the migration: the model the vote lands plus one inert
    value, so its measured comparison against that baseline is level; its
    distinct chunks as (digest, wrapper, raw length) in digest order."""
    fields = {(i, 0): struct.pack("<f", 1.0) + bytes(4 * t.length(0) - 4)
              for i, t in enumerate(TINY.layout) if t.name in CANDIDATE_CELLS}
    chunks = sorted({H("chunk", raw): raw for raw in fields.values()}.items())
    return Model(TINY, fields), [(digest, V1 + blob(raw), len(raw)) for digest, raw in chunks]


def proposal(net, title, bit, start, timeout):
    """A mapping-zero Migration proposal from the genesis rules to the
    successor table under `title`, with every object it stages."""
    rules = net.rules
    active = net.parent.book.active_data[41, rules]
    table = successor_table()
    table_id = H("parameters", table)
    spec = H("upgrade-spec", title.encode())
    definition = V1 + rules + spec + active[66:98] + table_id + active[130:]
    successor = H("rules", definition)
    model, chunks = candidate()
    transform = b"founding mapping zero"
    transform_id = H("migration-transform", transform)
    staging = len(model.manifest) + sum(len(wrapper) for _, wrapper, _ in chunks)
    inventory = root([digest + u32(length) for digest, _, length in chunks])
    migration = (V1 + rules + model.id + transform_id + rules + inventory + u64(staging) + u64(1 + len(chunks))
                 + u8(0))
    artifact = H("migration", migration)
    roots = {successor, artifact, *(definition[i:i + 32] for i in range(34, 290, 32))}
    raw = (V1 + u8(2) + string(title, 120) + spec + rules + successor + option(artifact) + seq(sorted(roots), 64)
           + u8(bit) + u64(start) + u64(timeout) + u32(1))
    objects = [(32, table_id, table), (41, successor, definition), (43, spec, title.encode()),
               (45, artifact, migration), (46, transform_id, transform), (17, model.id, model.manifest),
               *((16, digest, wrapper) for digest, wrapper, _ in chunks)]
    return raw, objects


def objects_json(objects):
    return [[kind, digest.hex(), raw.hex()] for kind, digest, raw in objects]


def posting(p, key, nonce, raw):
    """A SignedTx 3 posting `raw`; an account's first record reveals its rule."""
    sender = Participant(key.account, nonce=nonce, initial=key.rule if nonce == 0 else None)
    tx = Tx(p.net, sender, (upgrade.Propose(raw),), LIMIT, 0, p.height + 80, max_base=1, policy=SAFETY_POLICY)
    return tx.signed(key)


def scored_items(pair, number):
    """Every row of `pair` as comparison `number`: the 1544 stored rows and
    the eight generated safety jobs, scored on the real runtime."""
    draw, items = pair.draw, []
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
            items.append(SafetyItem(number, position, kind, ordinal, rows[0], rows[1], *histories))
    return tuple(items)


def migration_body(chain, p):
    """The scheduled block on `p`: comparison 0 of the migration measured on
    its draw, the Transition of its outcome and no coverage page."""
    prepared = checked_activation(chain.network, p, chain.staged)
    net, _ = domain(p, prepared)
    pair, = prepared.comparisons(p, net)
    items = scored_items(pair, 0)
    stats, = SafetyItemTable((pair,), items).statistics(p.book.settings)
    # No permanent test exists, so the candidate's coverage tail is empty.
    passed = stats["guards_pass"] and stats["D"] >= 8 * stats["se"]
    framed = migration_outcome(p, prepared, passed)
    return SafetyBody(transition=H("transition", framed.transition.encode()), items=items), passed


def ranges(eligible):
    """The eligible heights of a predecessor list as inclusive ranges."""
    out = []
    for height, predecessor in enumerate(eligible):
        if predecessor != height:
            continue
        if out and out[-1][1] + 1 == height:
            out[-1][1] = height
        else:
            out.append([height, height])
    return out


class Compact:
    """Full rows with their ledger stream as the changes from the parent's
    row and their eligible heights as inclusive ranges."""

    def __init__(self):
        # The ledger streams of the latest full rows by block ID.
        self.recent = []

    def rows(self, rows):
        return [self.row(row) for row in rows]

    def row(self, row):
        row = dict(row)
        history = row.get("history")
        if history and "eligible" in history:
            row["history"] = history | dict(eligible=ranges(history["eligible"]))
        ledger = row.get("ledger")
        if not ledger or "leaves" not in ledger:
            return row
        stream = {(space, key): value for space, key, value in ledger["leaves"]}
        if row.get("parent") is not None:
            before = next(leaves for block, leaves in reversed(self.recent) if block == row["parent"])
            changes = [[space, key, stream.get((space, key))] for space, key in sorted(set(before) | set(stream))
                       if before.get((space, key)) != stream.get((space, key))]
            row["ledger"] = {k: v for k, v in ledger.items() if k != "leaves"} | dict(changes=changes)
        self.recent = (self.recent + [(row["origin"]["id"], stream)])[-4:]
        return row


def proposal_chain():
    chain = Chain(funded_network())
    chain.staged = tokenizer_files()
    return chain


def stage_objects(chain, record):
    for kind, digest, raw in record.get("objects") or ():
        chain.staged[kind, bytes.fromhex(digest)] = bytes.fromhex(raw)


class ProposalProducer(Producer):
    """The scripted proposal history from one store's production paths."""

    def __init__(self):
        self.chain = proposal_chain()
        self.compact = Compact()
        self.stream, self.rows = [], [self.compact.row(self.chain.genesis_row())]
        self.last = None

    def submit(self, record, *, expect):
        stage_objects(self.chain, record)
        rows, checked = self.chain.stage(record)
        require(rows[-1]["outcome"] == expect, f"own record {record['height']} {record['case']}: {rows[-1]}")
        self.stream.append(record)
        self.last = rows[-1]
        self.rows.extend(self.compact.rows(rows))
        return checked

    def produce(self, parent, body, *, attempt=0, objects=(), **options):
        stage_objects(self.chain, dict(objects=objects_json(objects)))
        record, result = self.build(parent, body, **options)
        if objects:
            record["objects"] = objects_json(objects)
        checked = self.submit(record | dict(attempt=attempt), expect="accepted")
        # The producer's own expectation is the production result.
        tip = self.chain.head()
        if tip.id == result.child.id:
            expected = projection(result.child, tip.id, signed=body.transactions, summary=result.transactions,
                                  table=result.table)
            for group in GROUPS:
                require(expected[group] == self.last[group], f"height {result.child.height} {group} production")
        return checked.child

    def receipts(self, p):
        """Each Receipt 2's status and failed action."""
        out = []
        for r in self.chain.results[p.id].transactions["receipts"]:
            out.append((r[34], int.from_bytes(r[36:38], "little") if r[35] == 1 else None))
        return out

    def with_body(self, record, other, parent, case):
        """`record`'s header committing to `other`'s body, payloads and
        items, mined again as `case`."""
        source = SafetyHeader.decode(bytes.fromhex(other["header"]))
        changed = self.remined(record, parent, body_id=source.body_id, item_count=source.item_count,
                               item_root=source.item_root, package_bytes=source.package_bytes,
                               part_root=source.part_root)
        return changed | {key: other[key] for key in ("body", "payloads", "transactions", "registrations")} | dict(
            case=case)

    def idle_until(self, p, height):
        while p.height < height:
            p = self.produce(p, SafetyBody(), case="idle")
        return p

    def posting_debit(self, p, raw):
        """The units a posting of `raw` debits beyond its fee reservation."""
        return p.book.deposit_rate() * (146 + len(raw)) + upgrade.PRINCIPAL

    def run(self):
        with unscripted():
            return self._run()

    def _run(self):
        p = self.chain.network.parent
        first, objects = proposal(self.chain.network, "founding migration", 0, START, LOCK)
        later, later_objects = proposal(self.chain.network, "later founding migration", 1, LOCK, ACTIVATION)
        # Height 1: the funder posts the migration; its first record reveals its rule.
        p = self.produce(p, SafetyBody(transactions=(posting(p, FUNDER, 0, first),)), case="posting",
                         objects=objects)
        require(self.receipts(p) == [(0, None)], "posting")
        # Height 2: a second posting of the same proposal fails at its action with the fee kept.
        p = self.produce(p, SafetyBody(transactions=(posting(p, FUNDER, 1, first),)), case="second-posting")
        require(self.receipts(p) == [(1, 0)], "second posting")
        # Heights 3-6: the later proposal posted from an account funded one
        # unit short of its fee reservation, deposit and principal fails; with
        # that unit and the spent fee it posts.
        needed = base_fee(p.base, LIMIT) + self.posting_debit(p, later)
        p = self.produce(p, SafetyBody(transactions=(transfer(p, FUNDER, 2, SHORT.account, needed - 1, reveal=False, limit=1_500_000),)),
                         case="fund-short")
        p = self.produce(p, SafetyBody(transactions=(posting(p, SHORT, 0, later),)), case="short-posting",
                         objects=later_objects)
        require(self.receipts(p) == [(1, 0)], "short posting")
        missing = needed - p.book.spendable(SHORT.account)
        p = self.produce(p, SafetyBody(transactions=(transfer(p, FUNDER, 3, SHORT.account, missing, reveal=False),)),
                         case="top-up")
        require(p.book.spendable(SHORT.account) == needed, "exact funding")
        p = self.produce(p, SafetyBody(transactions=(posting(p, SHORT, 1, later),)), case="exact-posting")
        require(self.receipts(p) == [(0, None)], "exact posting")

        # The funder's pledged edit registers at 2020 for the trial opening
        # there; its landing at 2037 signals bit 0, the only vote of the
        # window [2017, 4033).
        p = self.idle_until(p, REGISTER - 1)
        edit = fixture_edit()
        commit = pledged_registration(p, FUNDER, edit)
        p = self.produce(p, SafetyBody(registrations=(commit.encode(),)), case="registration")
        while (terms := landing(p)) is None or terms.trial.a != commit.start:
            p = self.produce(p, SafetyBody(), case="idle")
        body, payloads = landing_body(p, FUNDER, edit, commit, signals=1)
        p = self.produce(p, body, case="landing", payloads=payloads)
        require(p.model.fields.items() <= candidate()[0].fields.items(), "candidate extends the landed model")
        row = p.book.proposals[0]
        require(row.yes > 0 and row.yes == row.total, "vote")
        # The window closes at the end of 4032: the first proposal locks for
        # activation at 6049 and supersedes the later one; both principals
        # are refunded at 4033.
        p = self.idle_until(p, LOCK - 1)
        row = p.book.proposals[0]
        require(row.status == 2 and (row.lock, row.activation) == (LOCK, ACTIVATION) and 1 not in p.book.proposals,
                "lock-in")
        before = p.book.spendable(FUNDER.account), p.book.spendable(SHORT.account)
        p = self.produce(p, SafetyBody(), case="refunds")
        require(p.book.spendable(FUNDER.account) - before[0] == upgrade.PRINCIPAL
                and p.book.spendable(SHORT.account) - before[1] >= upgrade.PRINCIPAL, "refunds")

        # The scheduled height: an ordinary body is refused; the measured
        # migration installs the candidate under the successor rules, with its
        # coverage option absent.
        p = self.idle_until(p, ACTIVATION - 1)
        idle = self.stream[-1]
        body, passed = migration_body(self.chain, p)
        require(passed, "measured migration")
        record, result = self.build(p, body, case="migration")
        self.submit(self.with_body(record, idle, p, "unmigrated"), expect="invalid")
        p = self.submit(record, expect="accepted").child
        require(bytes.fromhex(record["body"])[-1] == 0, "coverage option")
        require(p.rules == H("rules", next(raw for kind, _, raw in objects if kind == 41))
                and p.model.id == candidate()[0].id, "installed migration")
        # The migration body one height late is refused; the next block
        # carries a transfer under the successor table.
        late, _ = self.build(p, SafetyBody(), case="idle")
        self.submit(self.with_body(late, record, p, "late-migration"), expect="invalid")
        p = self.produce(p, SafetyBody(transactions=(transfer(p, FUNDER, 4, SHORT.account, 1, reveal=False),)),
                         case="successor")
        require(p.book.parameters == H("parameters", successor_table()), "successor table")
        return self


def replay_stream(directory):
    """Replay another implementation's stream from genesis in an empty store."""
    with unscripted():
        return _replay_stream(directory)


def _replay_stream(directory):
    chain = proposal_chain()
    compact = Compact()
    rows = [compact.row(chain.genesis_row())]
    for record in read_jsonl(directory / "blocks.jsonl"):
        stage_objects(chain, record)
        rows.extend(compact.rows(chain.stage(record)[0]))
    rows.append(compact.row(restart(chain)))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("mode", choices=("produce", "replay"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("out", type=Path, nargs="?")
    args = parser.parse_args()
    with test_work():
        if args.mode == "produce":
            producer = ProposalProducer().run()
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
