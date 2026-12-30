"""Exchange mined tiny blocks with the Rust store parity test.

Only signed public inputs and checked results cross the process boundary.
The height-one funding uses the isolated genesis checkpoint.
"""

import argparse
import json
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path

from check_node_trace import _commitments, _inputs, _proofs
from make_node_transitions import FUNDS, TIME_STEP, funded_checkpoint, registration, transaction
from nacre_ref import admission, consensus, replay
from nacre_ref.edits import credit, fixture, growth_charge
from nacre_ref.exam import evaluate
from nacre_ref.nbe import H, Reader, V2, require, root
from nacre_ref.network import Network
from nacre_ref.proofs import Settlement, build_ancestry
from nacre_ref.transactions import read_signed
from nacre_ref.verification import Comparison, ItemTable


PAYOUT = bytes([0x73]) * 32


def projection(result):
    p = result.child
    header = p.header
    return dict(height=p.height, id=p.id.hex(), state=p.state.hex(),
                model=p.model.id.hex(), rules=p.rules.hex(), chainwork=p.chainwork,
                gain=header.gain, target=p.target, improvements=p.improvements,
                capacity=list(p.controller.capacity))


def record(result, body, payloads=None, *, signed=(), columns=()):
    p = result.child
    out = projection(result) | dict(header=p.header.encode().hex(), body=body.hex(),
                                   comparisons=list(columns))
    if payloads:
        out["payloads"] = [[digest.hex(), raw.hex()] for digest, raw in payloads.items()]
    if signed:
        out["settlement"] = [[i, tx.hex(), receipt.hex()] for i, raw in enumerate(signed)
                             for tx, receipt in (Settlement.at(p).build(raw, result.transactions, i),)]
    if p.height > 1:
        out["ancestry"] = [p.height - 1, build_ancestry(p.previous, p).hex()]
    return out


def mine(network, parent, body, *, payloads=None):
    wire = body.encode()
    result = replay.replay(network, parent, wire, payloads, producer=PAYOUT,
                           time_ms=parent.times[-1] + TIME_STEP)
    return result, wire


def scored(parent, key, registered):
    commit, salt, digest, payload = registered
    terms = replay.landing(parent)
    trial = terms.trial
    view, draw, (_, ends, _) = replay.context(parent, trial)
    opening = admission.Reveal(parent.net, terms.anchor, trial.a, trial.j, commit.id,
                               key.account, draw.id, salt, digest, len(payload), 0, b"")
    signed = opening.core + key.authority(parent.net, "reveal-sign", opening.core, initial=False)
    edit = replace(fixture(0), version=V2)
    model, _ = edit.apply(parent.model, trial.a - 1, commit.declared.raw, anchor=parent.model.profile)
    pair = Comparison(1, draw, parent.model, model)
    table = ItemTable.build((pair,), (tuple(evaluate(draw, endpoint)[0]
                                           for endpoint in (pair.before, pair.after)),))
    measured, = table.statistics()
    quality = measured["D"]
    size_credit, _ = credit(parent.minimum, model.size)
    paid = quality + size_credit - growth_charge(parent.model.size, model.size)
    accepted = consensus.Accepted(signed, quality, size_credit, paid, model.id)
    improvement = consensus.Improvement(terms.anchor, trial.a, trial.j, trial.s, parent.ids[trial.s],
                                        draw.seed, view.id, draw.id, ends, root((commit.id,)), (accepted,))
    before, after = table.columns(0)
    columns = [dict(draw=draw.id.hex(), before_scores=H("exam-scores", before.encode()).hex(),
                    after_scores=H("exam-scores", after.encode()).hex())]
    return consensus.Body(improvement=improvement, items=tuple(table.items)), {digest: payload}, columns


def produce():
    network = Network()
    key = network.keys["author-a"]
    first, body = mine(network, network.parent, consensus.Body())
    parent = funded_checkpoint(network, first)
    prefix = [record(first, body) | dict(checkpoint=parent.state.hex())]
    registered = registration(parent, key)
    signed = transaction(parent, key, ((bytes([0x75]) * 32, 200_000),))
    block, body = mine(network, parent, consensus.Body(registrations=(registered[0].encode(),),
                                                        transactions=(signed,)))
    prefix.append(record(block, body, signed=(signed,)))
    parent = block.child
    while True:
        terms = replay.landing(parent)
        if terms is not None and terms.trial.a == registered[0].start:
            break
        block, body = mine(network, parent, consensus.Body())
        prefix.append(record(block, body))
        parent = block.child
        require(parent.height <= 19, "landing did not release")
    landing, payloads, columns = scored(parent, key, registered)
    block, body = mine(network, parent, landing, payloads=payloads)
    require(block.checked == 1544 and block.child.header.gain > 0, "checked Python landing")
    selected = record(block, body, payloads, columns=columns)
    selected["item_proofs"] = [[i, block.table.dispute(block.child.id, i).hex()]
                               for i in (0, block.child.header.item_count - 1)]

    sibling, body = mine(network, parent, consensus.Body())
    alternate = [record(sibling, body)]
    extension, body = mine(network, sibling.child, consensus.Body())
    alternate.append(record(extension, body))
    return dict(genesis=network.id.hex(), funds=FUNDS, prefix=prefix, landing=selected,
                alternate=alternate)


def stage(network, index, parent, row, *, missing=False, all_items=True):
    header, body, payloads, staged = _inputs(row)
    checked = index.stage(network, parent, body, {} if missing else payloads, header=header,
                          staged=staged, all_items=all_items)
    for field, value in projection(checked).items():
        require(row[field] == value, f"height {checked.child.height} {field} differs")
    _commitments(body, checked, row["comparisons"])
    _proofs(row, checked)
    for i, wire in row.get("item_proofs", ()):
        require(checked.table.dispute(checked.child.id, i) == bytes.fromhex(wire), f"item proof {i} differs")
    if "ancestry" in row:
        require(bytes.fromhex(row["ancestry"][1]) == build_ancestry(parent, checked.child),
                f"height {checked.child.height} ancestry bytes differ")
    for i, tx, receipt in row.get("settlement", ()):
        # Compare writer output after independent verification of the signed
        # bytes, including the witness and receipt path framing.
        proofs = Settlement.at(checked.child)
        raw = bytes.fromhex(tx)
        reader = Reader(raw, len(raw))
        reader.skip(34)
        read_signed(reader)
        require(proofs.build(raw[34:reader.pos], checked.transactions, i) == (raw, bytes.fromhex(receipt)),
                "settlement proof bytes differ")
    return checked


def check(data):
    network = Network()
    require((network.id.hex(), FUNDS) == (data["genesis"], data["funds"]), "fixture origin")
    choices = (data["landing"], data["rust"])
    for i, row in enumerate(choices):
        prefix = iter(data["prefix"])
        first_row = next(prefix)
        origin = replay.BranchIndex(network.parent)
        first = stage(network, origin, network.parent, first_row)
        parent = funded_checkpoint(network, first)
        require(parent.state.hex() == first_row["checkpoint"], "height one checkpoint bytes")
        index = replay.BranchIndex(parent)
        for entry in prefix:
            parent = stage(network, index, parent, entry).child
            require(index.select().id == parent.id, f"height {parent.height} prefix selection")
        try:
            stage(network, index, parent, row, missing=True)
        except consensus.Pending as error:
            require("missing" in str(error), f"detached data: {error}")
        else:
            raise ValueError("absent detached payload advanced replay")
        require(index.select().id == parent.id, "pending changed published tip")
        landed = stage(network, index, parent, row, all_items=i == 0)
        require(landed.checked == 1544 and index.select().id == landed.child.id, "landing selection")
        losing = index.tip
        for entry in data["alternate"]:
            parent = stage(network, index, parent, entry).child
        require(index.select().id == parent.id and index.tip.model.id != losing.model.id, "disconnect")
        require(index.tip.improvements + 1 == losing.improvements, "disconnect improvement count")
    print("X2 checked both producer landings, two payload retries and two disconnects")


def active_case(exchange):
    """Rebuild the funded landing fixture and export public inputs for Rust checks."""
    from unittest import TestResult
    from unittest.mock import patch

    from reference.py.nacre_ref import node_samples, node_stats, replay as active_replay
    from reference.py.nacre_ref.consensus import Pending
    from reference.py.tests.test_node_landings import LandingsTest

    class FundedExchange(LandingsTest):
        def cold(self, run, checkpoint, *, layout):
            full = super().cold(run, checkpoint, layout=layout)
            landing = next(entry for entry in run.records if entry["expected"]["rows"] == 3120)
            block = bytes.fromhex(landing["id"])
            expected = full.results[block]
            table = expected.table
            draw = table.pairs[0].draw
            wire = run.archive._load(landing)
            parent = expected.child.previous
            positions = None
            for controlled in (True, False):
                index = active_replay.BranchIndex(parent, resources=self.resources())
                with self.assertRaises(Pending):
                    index.stage(self.net, parent, wire.body, {}, header=wire.header)
                self.assertEqual(index.select().id, parent.id)
                self.assertNotIn(block, index.nodes)
                entropy = patch.object(node_samples.secrets, "randbelow", return_value=0)
                with entropy if controlled else nullcontext():
                    actual = index.stage(self.net, parent, wire.body, wire.payloads,
                                         header=wire.header, staged=wire.staged)
                self.assertEqual(actual.child.state, expected.child.state)
                self.assertEqual(actual.work, expected.work)
                self.assertEqual(actual.charged, expected.charged)
                self.assertEqual(actual.child.outcome_baseline, expected.child.outcome_baseline)
                self.assertEqual(actual.child.outcome_difficulty, expected.child.outcome_difficulty)
                self.assertEqual(actual.checked, 100)
                self.assertEqual(index.select().id, block)
                if controlled:
                    positions = actual.checked_positions

            draw_height = active_replay.landing(parent).trial.s
            models = [table.pairs[0].before, *(pair.after for pair in table.pairs)]
            public_proof = full.item_proof(block, 2, draw.schedule.rows - 1)
            self.assertEqual(full.dispute(public_proof)["reason"], "item-correct")
            store = exchange.parent / "models"
            store.mkdir()
            for model in models:
                (store / f"{model.id.hex()}.manifest").write_bytes(model.manifest)
                for digest, raw in model.chunks.items():
                    (store / digest.hex()).write_bytes(raw)
            out = dict(
                record(expected, wire.body, wire.payloads),
                work_key=consensus.work_key(parent.ids, expected.child.height).hex(),
                rows=draw.schedule.rows,
                pool=parent.book.active_data[30, parent.column.pool].hex(),
                draw=draw.wire.hex(),
                draw_headers=[parent.ancestor(height).header.encode().hex()
                              for height in range(draw_height, parent.height + 1)],
                models=[model.id.hex() for model in models],
                ordinals=list(draw.ordinals),
                sample=list(positions),
                item_proof=public_proof.hex(),
                comparisons=[dict(draw=draw.id.hex(), before_scores=c.before_scores.hex(),
                                  after_scores=c.after_scores.hex()) for c in table.commitments],
                statistics=[dict(D=score["D"], se=score["se"], guards=score["guards_pass"],
                                 threshold=score["threshold"], endpoints=[score["before"]["U"], score["after"]["U"]])
                            for j, pair in enumerate(table.pairs)
                            for score in (node_stats.paired_statistics(pair, table.iter_pair(j),
                                                                       parent.book.settings),)],
            )
            # The active headers are parsed by the checked Rust envelope.
            # Their ancestry is already checked by the Python fresh store.
            out.pop("ancestry", None)
            exchange.write_text(json.dumps(out), encoding="utf-8")
            return full

    result = TestResult()
    FundedExchange.setUpClass()
    try:
        FundedExchange("test_funded_positive_scale_adjacent_and_omitted").run(result)
    finally:
        FundedExchange.doClassCleanups()
    require(result.wasSuccessful(), "\n".join(message for _, message in result.errors + result.failures))


def rust_active(exchange):
    """Read a Rust-produced policy-1 landing with the independent reference.

    The reference rebuilds the Pool 3 catalog, View, delay seed and Draw 2,
    reproduces every row of the comparison on the exported endpoints, and
    compares the bytes, root, statistics, credited claim and item proofs.
    The header work is the Rust test engine's and is checked there.
    """
    from reference.py.nacre_ref import parameters
    from reference.py.nacre_ref.catalog import Catalog, Policy1Catalog, View
    from reference.py.nacre_ref.consensus import Improvement, TestHeader
    from reference.py.nacre_ref.exam import Policy1Draw
    from reference.py.nacre_ref.guards import fixture_text
    from reference.py.nacre_ref.model import TINY, Model
    from reference.py.nacre_ref.nbe import H as RH, Reader as RReader, root as rroot, require as rrequire, varint
    from reference.py.nacre_ref.node_jobs import JobExecution
    from reference.py.nacre_ref.node_rows import RowLayout, result_prefix
    from reference.py.nacre_ref.node_stats import admit_edit, paired_statistics
    from reference.py.nacre_ref.node_stream import local_reservations
    from reference.py.nacre_ref.outcome import Family, FrozenPlan, Plan, Registry
    from reference.py.nacre_ref.records import Records
    from reference.py.nacre_ref.scorer import scorer_definition
    from reference.py.nacre_ref.staging import TAGS
    from reference.py.nacre_ref.trials import check_delay
    from reference.py.nacre_ref.verification import (Comparison, Policy1ItemTable, bind_policy1_dispute,
                                                      item_result_id)

    data = json.loads(exchange.read_bytes())
    raw = bytes.fromhex(data["header"])
    body = bytes.fromhex(data["body"])
    payloads = {bytes.fromhex(k): bytes.fromhex(v) for k, v in data["payloads"]}
    table = bytes.fromhex(data["parameters"])
    settings = parameters.decode(table)
    reader = RReader(raw, len(raw))
    header = TestHeader._read(reader)
    reader.finish()
    # The Rust gate mines under its synthetic test work, which Rust checks.
    rrequire(header.id.hex() == data["id"], "header ID")
    rrequire(header.parameters == RH("parameters", table), "parameter table")
    rrequire(header.body_id == RH("block-body", body), "body ID")
    package = body + b"".join(payloads[k] for k in sorted(payloads))
    rrequire(header.package_bytes == len(package), "package bytes")
    rrequire(header.part_root == rroot(package[i:i + (1 << 20)] for i in range(0, len(package), 1 << 20)),
             "part root")

    # The isolated Pool 3: the pinned tiny Pool with families 0 and 3 enabled.
    records = Records()
    fixture = Catalog(records)
    tags = {tag: kind for kind, tag in TAGS.items()}
    objects = {(tags[rec["tag"]], ident): bytes.fromhex(rec["nbe"])
               for (_, ident), rec in records.items.items() if rec["tag"] in tags}
    registry = Registry(tuple(Family(i, 1, int(i == 3), i in (0, 3)) for i in range(32)))
    old = objects[30, fixture.id]
    pool = b"\x03\x00\x00\x01\x00" + old[5:] + registry.extension()
    rrequire(pool == bytes.fromhex(data["pool"]) and RH("exam-pool", pool) == header.pool, "Pool 3")
    objects[30, header.pool] = pool
    base = Policy1Catalog.load_for_test(header.pool, fixture.suites, objects.get, fixture_text,
                                        registry=registry, counterparts=(fixture.entries[24][0].family,))

    r = RReader(body, len(body))
    r.version(bytes([7, 0]))
    rrequire((r.varint(), r.varint(), r.uint(1), r.uint(1)) == (0, 0, 0, 1), "landing body prefix")
    improvement = Improvement.read(r, settings[6, "Segments"][0], 1, policy=1)
    rows = body[r.pos:]
    accepted, = improvement.edits
    view = View(base)
    rrequire(improvement.view == view.id, "trial View")
    net = bytes.fromhex(data["net"])
    seed = check_delay(net, improvement.draw_height, improvement.draw_block, improvement.ends,
                       segments=settings[6, "Segments"][0], steps=settings[6, "Steps"][0])
    rrequire(improvement.seed == seed, "delay seed")
    plan = Plan.decode(bytes.fromhex(data["plan"]), registry)
    rrequire(plan == Plan.initial(registry), "frozen Plan")
    draw = Policy1Draw.from_view(seed, view, FrozenPlan(registry, plan))
    rrequire(draw.id == improvement.draw and draw.schedule.rows == 1544, "Draw 2")

    store = exchange.parent / "models"
    models = []
    for model_id in data["models"]:
        manifest = (store / f"{model_id}.manifest").read_bytes()
        chunks = {bytes.fromhex(path.name): path.read_bytes() for path in store.iterdir()
                  if not path.name.endswith(".manifest")}
        model = Model.restore(TINY, manifest, chunks)
        rrequire(model.id.hex() == model_id, "endpoint model")
        models.append(model)
    before, after = models
    rrequire(accepted.after == after.id == header.model, "child model")
    pair = Comparison(1, draw, before, after, scorer_definition=scorer_definition(before.profile))
    with JobExecution.for_test(settings, resources=local_reservations()) as jobs:
        wires = [item.encode(draw=draw) for item in pair.produce(jobs)]
        produced = varint(1544) + b"".join(wires)
        if produced != rows:
            offset = next(i for i, (a, b) in enumerate(zip(produced, rows)) if a != b) if len(produced) == len(rows) \
                else min(len(produced), len(rows))
            raise ValueError(f"Rust rows differ from the reference production at byte {offset}")
        prefix = result_prefix(RowLayout(draw), before.id, after.id)
        rrequire(rroot(item_result_id(prefix, wire) for wire in wires) == header.item_root, "item root")
        checked = Policy1ItemTable.read(RReader(rows), (pair,), 1544, header.item_root, jobs=jobs)
        statistics = paired_statistics(pair, checked.iter_pair(0), settings)
        gain, minimum = admit_edit(pair, accepted, data["minimum"], statistics,
                                   cells_per_tick=settings[4, "CellsPerTick"][0])
        rrequire(gain == header.gain >= header.last_target > 0, "credited gain and demand")
        rrequire((statistics["D"], statistics["se"]) == (data["quality"], data["se"]), "statistics")
        rrequire(minimum == data["next_minimum"], "record minimum")
        for index, wire in data["item_proofs"]:
            proof = bytes.fromhex(wire)
            rrequire(checked.dispute(header.id, index, jobs=jobs) == proof, f"item proof {index}")
            located, _, _ = bind_policy1_dispute(proof, header.id, (pair,), 1544, header.item_root, jobs=jobs,
                                                 table=checked)
            rrequire(located == index, f"item proof {index} location")
    print(f"X2 Python read the Rust policy-1 landing: 1544 rows, D={statistics['D']}, gain={gain}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("produce", "check", "active", "rust-active"))
    parser.add_argument("exchange", type=Path)
    args = parser.parse_args()
    if args.mode == "produce":
        args.exchange.write_text(json.dumps(produce()), encoding="utf-8")
    elif args.mode == "check":
        check(json.loads(args.exchange.read_bytes()))
    elif args.mode == "active":
        active_case(args.exchange)
    else:
        rust_active(args.exchange)


if __name__ == "__main__":
    main()
