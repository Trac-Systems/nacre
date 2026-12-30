"""Mine the isolated Rules histories with the pinned RandomX engine."""
import argparse
import os
from contextlib import ExitStack
from dataclasses import replace
from gzip import GzipFile
from hashlib import sha256
from json import dumps
from pathlib import Path
from tempfile import TemporaryDirectory

from nacre_ref import admission, capacity, outcome, parameters, staging, transactions, trials, upgrade
from nacre_ref.consensus import Accepted, Body, Improvement, Rejection, stamped, work_key, work_key_height
from nacre_ref.edits import credit, fixture, growth_charge
from nacre_ref.exam import evaluate
from nacre_ref.ledger import Account
from nacre_ref.model import PINS
from nacre_ref.nbe import H, NONE, Reader, V1, V2, option, require, root, seq, string, u8, u16, u32, u64
from nacre_ref.network import Network, state
from nacre_ref.node_produce import mine, prepare
from nacre_ref.proofs import Settlement, ancestry, build_ancestry
from nacre_ref.records import jsonable
from nacre_ref.replay import UnsupportedSuccessor, checked_activation, context, landing, replay, trial_rules
from nacre_ref.trace import render
from nacre_ref.trace_paths import NODE_TRANSITIONS
from nacre_ref.verification import Comparison, ItemTable


FUNDS = 50_000_000_000
TIME_STEP = 1_200_000
WINDOW = upgrade.WINDOW
POST = 512
START, LOCK, ACTIVATE = (1 + 2 * WINDOW, 1 + 3 * WINDOW, 1 + 4 * WINDOW)
BIT = 0


def inputs():
    directory = Path(os.environ["NACRE_TEXT_TOKENIZER_DIR"])
    names = ("tokenizer.json", "tokenizer_config.json", "chat_template.jinja")
    return {(35, bytes.fromhex(digest)): (directory / name).read_bytes()
            for (_, digest), name in zip(PINS, names, strict=True)}


def proposal(network, roster, report, spec, *, drift=False):
    """Build the exact direct roots and detached records from the prepared pins."""
    p = network.parent
    active = staging._active(network, p.book)
    old = active[41, p.rules]
    direct = {kind: old[34 + 32*i:66 + 32*i] for i, kind in enumerate(staging.DIRECT)}
    detached = {}

    def put(kind, raw):
        digest = H(staging.TAGS[kind], raw)
        detached[kind, digest] = raw
        return digest

    bridge = None
    if drift:
        # The isolated bridge permits only the policy flags to change.
        # Exercise the separate 10 §4 example with a valid ordinary Rules successor.
        spec = b"Isolated Rules drift fixture. Set BaseMax to one.\n"
        settings = dict(p.book.settings)
        _, low, high, unit = settings[7, "BaseMax"]
        settings[7, "BaseMax"] = (1, low, high, unit)
        table = V1 + seq(parameters.encoded_rows(settings))
    else:
        direct[30] = put(30, outcome.policy1_pool(active[30, direct[30]], roster))
        table = parameters.table(puzzle=parameters.PUZZLE, active=True)
        bridge = put(73, outcome.ExamBridge(p.rules, direct[30], put(43, report)).encode())
    direct[32] = put(32, table)
    direct[43] = put(43, spec)
    successor = put(41, V1 + p.rules + b"".join(direct.values()) + option(bridge))
    roots = {successor, *direct.values()}
    if bridge is not None:
        roots.add(bridge)
    title = "Isolated bounds drift" if drift else "Isolated outcome credit"
    raw = (V1 + u8(0) + string(title) + direct[43] + p.rules + successor + NONE
           + seq(sorted(roots)) + u8(BIT) + u64(START) + u64(LOCK) + u32(1))
    return upgrade.Propose(raw), detached


def funded_checkpoint(network, first):
    """Match the Rust height-one fixture funding after independently checking block one."""
    p = first.child
    key = network.keys["author-a"]
    book = p.book.copy()
    book.accounts[key.account] = Account(FUNDS, key.rule)
    wire = state(None, network.upgrade, p.minimum, book, p.supply + FUNDS, p.base, p.opening, p.tail)
    return replace(p, book=book, state=wire)


def transaction(p, key, actions, *, policy=0, net=None, offset=0, limit=400_000):
    nonce = p.book.accounts[key.account].lanes[0] + offset
    tx = transactions.Tx(net or p.net, transactions.Participant(key.account, nonce=nonce),
                         actions, limit, 0, p.height + 1, max_base=p.base, policy=policy)
    return tx.signed(key)


def registration(p, key):
    t = trials.open_trial(p.height + 1, p.reset, trial_rules(p.book),
                          maturity=p.book.parameter(7, "Maturity"))
    edit = replace(fixture(0), version=V2)
    raw = edit.payload()
    payload = H("edit-payload", raw)
    limits = capacity.edit_limits(p.controller.capacity, p.controller.rules)
    declaration = admission.Declaration.read(Reader(edit.declaration(p.height)), limits)
    salt = H("commit-hide", p.id + key.account)
    hidden = H("commit-hide", u16(6) + p.net + p.id + u64(t.a) + u64(t.j)
               + key.account + salt + payload)
    record = admission.Commitment(p.net, p.id, t.a, t.j, p.rules, p.column.pool,
                                  key.account, key.account, hidden, None, None, declaration, 0, 0, b"")
    stamp = 0
    while not stamped(record.core, free=True):
        stamp += 1
        record = replace(record, stamp=stamp)
    auth = key.authority(p.net, "commit-sign", record.core, initial=False)
    signed = replace(record, auth=Reader(auth).blob(32768))
    return signed, salt, payload, raw


def vote(p, key, registered):
    commit, salt, payload, raw = registered
    terms = landing(p)
    t = terms.trial
    view, draw, (_, ends, _) = context(p, t)
    opening = admission.Reveal(p.net, terms.anchor, t.a, t.j, commit.id, key.account,
                               draw.id, salt, payload, len(raw), 1 << BIT, b"")
    opening = opening.core + key.authority(p.net, "reveal-sign", opening.core, initial=False)
    edit = replace(fixture(0), version=V2)
    model, _ = edit.apply(p.model, t.a - 1, commit.declared.raw, anchor=p.model.profile)
    pair = Comparison(1, draw, p.model, model)
    table = ItemTable.build((pair,), (tuple(evaluate(draw, endpoint)[0] for endpoint in (p.model, model)),))
    measured, = table.statistics()
    quality = measured["D"]
    size_credit, _ = credit(p.minimum, model.size)
    paid = quality + size_credit - growth_charge(p.model.size, model.size)
    accepted = Accepted(opening, quality, size_credit, paid, model.id)
    improvement = Improvement(terms.anchor, t.a, t.j, t.s, p.ids[t.s], draw.seed, view.id, draw.id,
                              ends, root((commit.id,)), (accepted,))
    return Body(improvement=improvement, items=tuple(table.items)), {payload: raw}


def block(network, parent, body, *, detached, payloads=None):
    raw = body.encode()
    result = replay(network, parent, raw, payloads, staged=detached,
                    producer=network.keys["producer"].account, time_ms=parent.times[-1] + TIME_STEP)
    return raw, result


def active_block(network, parent, detached, signed=()):
    template = prepare(network, parent, network.keys["producer"].account, transactions=signed,
                       staged=detached, time_ms=parent.times[-1] + TIME_STEP)
    header = mine(template, parent)
    return template.body, replay(network, parent, template.body, header=header.encode(), staged=detached)


def record(result, body, payloads):
    p = result.child
    return dict(height=p.height, block=p.id, header=p.header.encode(), body=body,
                payloads=[dict(id=digest, nbe=raw) for digest, raw in sorted(payloads.items())],
                state=p.state, work=p.chainwork, work_key=work_key(p.ids, p.height), work_key_height=work_key_height(p.height))


def proofs(result, signed):
    p, summary = result.child, result.transactions
    tx, receipt = Settlement.at(p).build(signed, summary, 0)
    return dict(id=summary["ids"][0], tx=tx, receipt=receipt)


def history(network, p, detached, action, archive, *, drift):
    key = network.keys["author-a"]
    pid = H("proposal", action.proposal)
    branch = "drift" if drift else "prepared"
    cases = {}
    signed = transaction(p, key, (action,))
    raw, result = block(network, p, Body(transactions=(signed,)), detached=detached)
    require(result.transactions["bills"][0]["status"] == 0, "Rules posting")
    cases["post"] = record(result, raw, {}) | proofs(result, signed)
    archive(branch, record(result, raw, {}))
    p = result.child
    review_height = p.height + WINDOW
    require(review_height < START, "public review interval")
    first_signal = START + 1
    landing_height = first_signal + p.book.parameter(6, "TrialBlocks") - 1
    registered = None
    for height in range(p.height + 1, ACTIVATE):
        body, payloads = Body(), {}
        if height in (first_signal, ACTIVATE - 1):
            registered = registration(p, key)
            body = Body(registrations=(registered[0].encode(),))
            if height == ACTIVATE - 1 and drift:
                # The actual parent must exceed the successor BaseMax after
                # metered successful transactions under the predecessor.
                transfer = (key.account, 1)
                signed = tuple(transaction(p, key, (transfer,) * 64, offset=i) for i in range(55))
                body = replace(body, transactions=signed)
        elif height == landing_height:
            body, payloads = vote(p, key, registered)
        raw, result = block(network, p, body, detached=detached, payloads=payloads)
        p = result.child
        row = p.book.proposals[BIT]
        if height in (first_signal, ACTIVATE - 1):
            require(any(entry.commit.id == registered[0].id for entry in p.registrations), "enrollment")
        if height == review_height:
            checked = p.book.staged[pid]
            checked.available(pid, p.rules, p.column.pool)
            cases["review"] = dict(height=height, block=p.id, checked_visits=len(checked.visits),
                                   status=row.status, proposal=pid)
        if height == START:
            require(row.status == 1 and row.start == START and (row.yes, row.total) == (0, 0), "start")
        if height == landing_height:
            require(row.yes == row.total == p.header.gain > 0 and result.checked == 1544, "signaling gain")
            cases["signal"] = record(result, raw, payloads) | dict(yes=row.yes, total=row.total)
        if height == LOCK - 1:
            require((row.status, row.lock, row.activation, row.refunded) == (2, LOCK, ACTIVATE, True), "lock")
            cases["lock"] = dict(height=height, block=p.id, lock=row.lock, activation=row.activation,
                                 state=p.state)
        if height == LOCK:
            require(p.book.values[15, pid][-16:] == bytes(16), "locked proposal principal refund")
            cases["refund"] = dict(height=height, block=p.id, state=p.state)
        if height == ACTIVATE - 1:
            require(p.base == (2 if drift else 1), "actual parent base rate")
            cases["parent"] = record(result, raw, payloads) | dict(base_rate=p.base)
        archive(branch, record(result, raw, payloads))
        if height % 1000 == 0:
            print(f"{branch} height {height}", flush=True)
    return p, pid, cases


def transitions(network, detached, parent, pid, cases, archive, *, drift):
    key = network.keys["author-a"]
    transfer = (network.keys["author-b"].account, 200_000)
    if drift:
        choices = (("failed", parent, 1),)
    else:
        split = Rejection(ACTIVATE, parent.id, pid, upgrade.rejection_digest(parent, pid))
        choices = (("active", parent, 0), ("rejected", replace(parent, splits=(split,)), 3))
    for label, p, expected in choices:
        activation = checked_activation(network, p, detached)
        transition = activation.transition
        require(transition.outcome == expected, label)
        # The transfer creates the recipient account (NEW_ACCOUNT_WORK units).
        signed = transaction(p, key, (transfer,), policy=int(expected == 0), net=activation.domain(p),
                             limit=2_000_000)
        if expected == 0:
            raw, result = active_block(network, p, detached, (signed,))
        else:
            body = Body(transactions=(signed,), transition=H("transition", transition.encode()))
            raw, result = block(network, p, body, detached=detached)
        child = result.child
        require(result.transactions["bills"][0]["status"] == 0, "activation transaction")
        require(child.last_transition == ACTIVATE and child.reset == ACTIVATE and not child.registrations
                and child.opened_trial is None and not child.book.proposals
                and (15, pid) not in child.book.values, "scheduled cancellation and retirement")
        require(child.book.upgrade_receipts[pid][-1] == expected, "activation receipt")
        require((child.improvements, child.target, child.minimum, child.model.id)
                == (p.improvements, p.target, p.minimum, p.model.id), "preserve predecessor history")
        require(child.header.item_count == child.header.gain == 0, "transition has no comparisons")
        row = record(result, raw, {})
        archive(label, row)
        cases[label] = row | proofs(result, signed) | dict(transition=transition.encode(), net=child.net)
        if expected == 0:
            page = build_ancestry(parent.previous, child)
            require(ancestry(page, parent.previous, child.id, checked=child) == [parent.id, child.id],
                    "mixed ancestry proof")
            cases[label]["ancestry"] = page
            raw, result = active_block(network, child, detached)
            active = result.child
            plan = active.outcome_plan()
            trial = active.opened_trial
            require(raw == b"\x07" + bytes(6) and plan.scale == 0 and not any(plan.levels)
                    and trial.plan == plan and trial.trial.j == 0, "active zero-scale child")
            row = record(result, raw, {})
            archive(label, row)
            cases["zero_scale"] = row | dict(plan=plan.encode(trial.registry))


def generate(archive):
    report = (NODE_TRANSITIONS / "report.txt").read_bytes()
    spec = (NODE_TRANSITIONS / "successor.txt").read_bytes()
    roster = outcome.Registry(tuple(replace(family, enabled=True) for family in outcome.Registry.launch().families))
    network = Network._for_profile_tests(((roster, report, spec),))
    detached = inputs()
    default = Network()
    require(network.id != default.id and network.parent.column.policy == 0, "isolated prepared genesis")
    raw, result = block(network, network.parent, Body(), detached=detached)
    first = record(result, raw, {})
    archive("common", first)
    common = funded_checkpoint(network, result)
    funding = dict(block=common.id, state=common.state, account=network.keys["author-a"].account, amount=FUNDS)
    for height in range(2, POST):
        raw, result = block(network, common, Body(), detached=detached)
        common = result.child
        archive("common", record(result, raw, {}))
        if height % 100 == 0:
            print(f"common height {height}", flush=True)
    cases = {}
    objects = {}
    for drift in (False, True):
        action, additions = proposal(network, roster, report, spec, drift=drift)
        objects.update(additions)
        supplied = detached | additions
        p, pid, branch = history(network, common, supplied, action, archive, drift=drift)
        transitions(network, supplied, p, pid, branch, archive, drift=drift)
        cases["drift" if drift else "prepared"] = branch
        if not drift:
            try:
                checked_activation(default, p, supplied)
            except UnsupportedSuccessor as error:
                require(error.parameters == (parameters.BLOCK_VERSION,), "default network rejection stage")
            else:
                raise ValueError("default network admitted isolated pins")
        del p
    definitions = [(item["inputs"]["file"], bytes.fromhex(item["nbe"])) for item in network.trace["objects"]
                   if item["type"] == "FormatDefinition"]
    return dict(genesis=network.id, default_genesis=default.id, window=WINDOW, time_step=TIME_STEP,
                source_revision=network.trace["source_revision"], cases=cases, first=first, funding=funding,
                definition_10=dict(definitions)[10], active_objects=[
                    dict(kind=kind, id=digest, nbe=raw) for (kind, digest), raw in sorted(objects.items())
                ], report_sha256=sha256(report).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="remine and compare the boundary vectors")
    parser.add_argument("--output", type=Path, default=NODE_TRANSITIONS / "history.json")
    parser.add_argument("--archive", type=Path, help="also save every complete mined block in a gzip JSONL file")
    args = parser.parse_args()
    if args.archive is not None and args.archive.resolve() == args.output.resolve():
        parser.error("--archive and --output need distinct paths")
    with ExitStack() as scratch:
        if args.archive is not None:
            path = Path(scratch.enter_context(TemporaryDirectory(dir=args.archive.parent))) / "archive"
            with path.open("wb") as output, GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as stream:
                def archive(branch, block):
                    row = jsonable(dict(branch=branch, **block))
                    stream.write((dumps(row, separators=(",", ":")) + "\n").encode())
                    if block["height"] % 100 == 0:
                        stream.flush()
                data = render(jsonable(generate(archive)))
        else:
            data = render(jsonable(generate(lambda *_: None)))
        if args.check:
            require(args.output.read_bytes() == data, "transition vectors changed")
        else:
            summary = Path(scratch.enter_context(TemporaryDirectory(dir=args.output.parent))) / "summary"
            summary.write_bytes(data)
            summary.replace(args.output)
        if args.archive is not None:
            path.replace(args.archive)
    print(f"{args.output.name} {sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
