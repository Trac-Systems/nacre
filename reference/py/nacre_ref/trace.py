"""Construct four isolated histories and their rejection cases."""
import json
from dataclasses import asdict, replace
from itertools import count

from . import admission, capacity, ledger, rewards, transactions, trials
from .catalog import ExamPost, Exams, Source, blob_id, synthetic_tokens
from .consensus import (Accepted, Body, BUDGET, DRIFT, Improvement, NET, Pending, choose,
                        checkpoint_action, median, stamped, target, window)
from .crypto import signing_input
from .edits import Edit, credit, fixture
from .exam import Draw, Scores, draw_key, evaluate
from .nbe import (H, Reader, V1, V2, Z, blob, i64, list_proof, require, root, seq, string, u8, u64,
                  varint, verify_list)
from .network import Network, balances, record_model, state
from .parameters import PUZZLE
from .proofs import ancestry
from .records import Records, fixture_hash, jsonable
from .replay import Mismatch, availability, context, landing, replay
from .scorer import Work, rn
from .verification import Comparison, ItemTable, verify_dispute


def render(trace):
    """Canonical JSON bytes for both the disposable files and the in-memory replay."""
    return (json.dumps(trace, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def signature_input(rec, purpose, core, public):
    message, ctx = signing_input(NET, purpose, core)
    return rec.embedded("SigningMessage", message, purpose=purpose, context=ctx,
                        digest=message[-32:], public=fixture_hash("PublicKey", public))


def authority(rec, purpose, key, core, auth):
    msg = signature_input(rec, purpose, core, key.public)
    return rec.embedded("Authority", auth, message=msg, account=key.account, signer="Master")


def register(rec, network, anchor, edit):
    t = trials.open_trial(anchor.height+1, anchor.reset)
    payload = edit.payload()
    pid = rec.put("EditPayload", "edit-payload", payload, channel=edit.channel,
                  value_bits="3f800000", operations="Replace", profile=1)
    declared = edit.declaration(anchor.height)
    declaration = admission.Declaration.read(Reader(declared), capacity.edit_limits(capacity.Capacity()))
    did = rec.put("Declaration", "edit-declaration", declared, payload=pid, expected=anchor.height)
    records = {}
    for role in ("author-a", "author-b"):
        key = network.keys[role]
        domain = trials.V6 + anchor.net + anchor.id + u64(t.a) + u64(t.j)
        salt = fixture_hash("salt", domain + key.account + pid)
        hidden = rec.put("EditOpening", "commit-hide", domain + key.account + salt + pid,
                         anchor=anchor.id, trial=t.j, start=t.a, author=key.account, salt=salt, payload=pid)
        draft = admission.Commitment(anchor.net, anchor.id, t.a, t.j, anchor.rules, network.pool,
                                     key.account, key.account, hidden, None, None, declaration, 0, 0, b"")
        for nonce in count():
            draft = replace(draft, stamp=nonce)
            if stamped(draft.core, free=True):
                break
        auth = key.authority(anchor.net, "commit-sign", draft.core)
        signed = replace(draft, auth=Reader(auth).blob(32768))
        stamp = rec.put("StampInput", "commit-stamp", draft.core,
                        bits=PUZZLE["StampBits"] + PUZZLE["FreeBits"], nonce=draft.stamp)
        cid = rec.put("CommitmentCore", "commit-core", draft.core, net=NET, author=key.account, payer=key.account,
                      anchor=anchor.id, start=t.a, trial=t.j, rules=anchor.rules,
                      pool=network.pool, hidden=hidden, declaration=did, fee=0, bounty=None, expected=None,
                      stamp_digest=stamp)
        aid = authority(rec, "commit-sign", key, draft.core, auth)
        digest = rec.put("Commitment", "commit", signed.encode(), core=cid, authorization=aid, sponsor=None)
        records[digest] = (signed.encode(), key, salt)
    return payload, records


def open_edit(rec, entry, registration, payload, anchor, parent, draw):
    wire, key, salt = registration
    commit = entry.commit
    require(H("commit", wire) == commit.id)
    pid = H("edit-payload", payload)
    draft = admission.Reveal(commit.net, commit.anchor, commit.start, commit.trial, commit.id,
                             commit.author, draw.id, salt, pid, len(payload), 0, b"")
    auth = key.authority(commit.net, "reveal-sign", draft.core)
    reveal = draft.core + auth
    cid = rec.put("RevealCore", "reveal-core", draft.core, anchor=anchor.id, start=commit.start,
                  trial=commit.trial, commit=commit.id, author=key.account, draw=draw.id, salt=salt,
                  payload=pid, length=len(payload), signals=0)
    aid = authority(rec, "reveal-sign", key, draft.core, auth)
    rid = rec.put("Reveal", "reveal", reveal, core=cid, authorization=aid)
    edit = Edit.decode(payload, expected_version=V2)
    model, cost = edit.apply(parent.model, anchor.height, commit.declared.raw, anchor=anchor.model.profile)
    return model, reveal, rid, cost

def paired_receipts(rec, draw, parent, child, charge):
    change = charge["positions"] * 1073741824
    require(charge["raw_bytes"] <= 2**32 and charge["positions"] <= 4096)
    # Both layouts are fixed. Price every graded family at its full 256-ID
    # allowance before evaluation, then bill its actual prefix expansion.
    upper = sum(sum(Work(m).panel().values()) for m in (parent, child)) + change
    require(upper <= BUDGET, "panel capacity")
    results, ids, work, diagnostics = [], [], [], []
    for model in (parent, child):
        scores, guards, cost = evaluate(draw, model)
        raw = scores.encode()
        ids.append(rec.put("Scores", "exam-scores", raw, draw=draw.id, model=model.id, rows=1544))
        require(Scores.decode(raw) == scores, "score receipt round trip")
        results.append(scores)
        work.append(cost)
        for guard in guards:
            k, i = guard["kind"], guard["i"]
            base = rec.put("DrawKey", "exam-draw", draw_key(draw.seed, draw.pool, 2, k, i),
                           seed=draw.seed, pool=draw.pool, purpose=2, kind=k, i=i)
            for t, step in enumerate([guard, *guard.get("continuations", ())]):
                turn = step.pop("turn")
                require(turn == V1 + base + u8(t))
                if i % 2:
                    require(rec.put("Turn", "guard-sample", turn, base=base, t=t) == step["seed"])
                wire = step["generation"]
                step["generation"] = rec.embedded("Generation", wire, reason=wire[-1], count=wire[0])
        diagnostics.append(guards)
    pairs = [Comparison(1, draw, parent, child)]
    produced = ItemTable.build(pairs, [results])
    r = Reader(produced.encode())
    committed = ItemTable.read(r, pairs, len(produced.items), produced.root)
    r.finish()
    pair, = committed.statistics()
    test = rec.embedded("PairedTest", i64(pair["D"]) + u64(pair["se"]) + u8(pair["guards_pass"])
                        + u8(pair["quality_pass"]), parent=ids[0], child=ids[1], draw=draw.id)
    total = sum(sum(c.values()) for c in work) + change
    require(total <= upper, "panel work")
    return committed, dict(receipts=ids, comparison=pair, paired_test=test, generation=diagnostics,
                           work=work, change=change, total=total, budget=BUDGET, footprint=charge)


def patch(rec, old, new):
    releases = []
    for p in (old, new):
        release = p.model.release(NET, p.id, p.height)
        rec.put("Release", "release", release, net=NET, block=p.id, height=p.height, model=p.model.id)
        releases.append(release)
    index, missing = new.model.patch(old.model, *releases)
    pid = rec.put("Patch", "patch", index, source=H("release", releases[0]), target=H("release", releases[1]),
                  manifest=new.model.id, missing=missing)
    transfers = {}
    for digest in missing:
        raw = new.model.chunks[digest]
        data = V1 + blob(raw)
        require(rec.put("Chunk", "chunk", data, skip=2 + len(varint(len(raw))), raw_bytes=len(raw),
                        model=new.model.id) == digest)
        transfers[digest] = data
    restored = old.model.install(index, *releases, transfers)
    require(restored.manifest == new.model.manifest and restored.fields == new.model.fields)
    return dict(patch=pid, missing=missing, transfer_bytes=sum(len(new.model.chunks[d]) for d in missing))


def dispute_case(rec, block_id, table, index, proof):
    pair, = table.pairs
    item = table.items[index]
    context = V2 + pair.draw.id + pair.before.id + pair.after.id
    digest = rec.put("ExamResult", "exam-result", context + item.encode(),
                     block=block_id, index=index, draw=pair.draw.id, before=pair.before.id, after=pair.after.id)
    require(digest == table.ids[index])
    evidence = rec.transport(70, "ItemDispute", proof, block=block_id, result=digest, root=table.root)
    verdict = verify_dispute(proof, block_id, table.pairs, len(table.items), table.root, BUDGET)
    return dict(case="item dispute", block=block_id, proof=evidence,
                verdict="invalid block" if verdict["upheld"] else "rejected dispute", **verdict)


def training(rec, p, terms, registrations):
    t = terms.trial
    view, draw, (start, ends, seed_input) = context(p, t)
    initial = rec.put("DrawInput", "draw-input", start, net=NET, s=t.s, block=p.ids[t.s])
    proof = rec.transport(7, "DelayProof", V1 + seq(ends), initial=initial, ends=ends,
                          steps_per_end=PUZZLE["Steps"])
    seed = rec.put("SeedInput", "seed", seed_input, net=NET, s=t.s, final=ends[-1])
    ordered = sorted((entry for entry in p.registrations if entry.commit.start == t.a),
                     key=lambda entry: admission.priority(entry, seed))
    require(len(ordered) == 2)
    winner = ordered[0]
    ranking = []
    for row in ordered:
        commit = row.commit
        rank_input = trials.V6 + commit.net + commit.anchor + u64(t.j) + seed + commit.core_id
        rank = rec.put("RegistrationOrder", "registration-order", rank_input,
                       core=commit.core_id, anchor=terms.anchor, trial=t.j, seed=seed)
        ranking.append(dict(core=commit.core_id, height=row.height, rank=rank, hidden=commit.hidden,
                            stamp=commit.stamp, id=commit.id, author=commit.author, bounty=None,
                            declaration=H("edit-declaration", commit.declared.raw),
                            locks=[dict(tensor=x.tensor, slot=x.slot, axes=x.axes) for x in row.locks],
                            fee=commit.fee, decision="selected" if row is winner else "omitted"))
    rec.put("View", "exam-view", view.wire, base=view.base, posts=view.posts)
    rec.put("Draw", "exam-items", draw.wire, seed=seed, pool=view.id, rows=len(draw.jobs))
    ids = [winner.commit.id]
    priority = root(ids)
    payload, registered = registrations
    skipped = next(iter(registered))
    info = dict(anchor=terms.anchor, draw_block=p.ids[t.s], delay=proof, seed=seed, view=view.id,
                draw=draw.id, ordered=ranking, ignored=[dict(height=t.a+1, id=skipped, reason="live turn")],
                admitted=ids, registration_root=priority, demand=target(p.successes, p.target, (p.height-p.reset)//18))
    anchor = p.ancestor(t.a-1)
    model, reveal, rid, charge = open_edit(rec, winner, registered[ids[0]], payload, anchor, p, draw)
    table, score = paired_receipts(rec, draw, p.model, model, charge)
    quality = score["comparison"]["D"]
    size_credit, _ = credit(p.minimum, model.size)
    edit = Accepted(reveal, quality, size_credit, quality + size_credit, model.id)
    info["accepted"] = rec.embedded("Accepted", edit.encode(), opening=rid, quality=quality, credit=size_credit,
                                    gain=edit.gain, after=model.id)
    improvement = Improvement(terms.anchor, t.a, t.j, t.s, p.ids[t.s], seed, view.id, draw.id, ends,
                              priority, (edit,))
    return Body(improvement=improvement, items=tuple(table.items)), info, score


def record_block(rec, key, header, body):
    require(rec.put("BlockBody", "block-body", body.encode(), registrations=[H("commit", x)
                for x in body.registrations], transactions=[], transition=None,
                improvement=bool(body.improvement), item_count=len(body.items)) == header.body_id)
    fields = asdict(header)
    del fields["nonce"], fields["score_auth"]
    return rec.put("BlockHeader", "block-header", header.encode(), core=None, score_auth=None,
                   nonce=header.nonce, **fields)


def account(rec, result):
    child = result.child
    before = child.previous
    changed = []
    leaves = before.leaves
    for key, (space, subject), raw in sorted(child.book.indexed(), key=lambda row: row[1]):
        if key in leaves:
            require(leaves[key] == raw)
            continue
        rec.put("StateKey", "state-key", u8(space) + subject, space=space, subject=subject)
        value = rec.put("StateValue", "state-value", raw, space=space, key=key, height=child.height)
        leaf = rec.put("StateLeaf", "state-leaf", key + value, key=key, value=value)
        changed.append(dict(space=space, key=key, value=value, leaf=leaf))
    require(state(rec, child.state[-32:], child.minimum, child.leaves, child.supply, child.base,
                  child.opening, child.tail) == child.state)
    producer_pay, _, _ = rewards.block_awards(result.gross, result.transactions["tips"])
    return dict(mint=result.minted, gross=result.gross, block_pay=result.block_pay, producer_pay=producer_pay,
                payout=result.payout, bond=child.header.bond, burned=result.burned,
                admission=result.fees, tx_units=result.transactions["units"], tips=result.transactions["tips"],
                base_before=before.base, base_after=child.base, ledger=child.state[2:34], changes=changed,
                opening_supply=before.supply, closing_supply=child.supply)


def negatives(rec, network, child, body, payloads, result):
    p, header, table = child.previous, child.header, result.table
    key = network.keys["producer"]
    cases = []
    pid, = payloads
    try:
        replay(network, p, body.encode(), header=header.encode())
    except Pending as exc:
        cases.append(dict(case="missing bytes", withhold=pid, verdict="pending", reason=str(exc), weight=0))
    try:
        replay(network, p, body.encode(), {pid: payloads[pid]+b"!"}, header=header.encode())
    except Pending as exc:
        cases.append(dict(case="changed input", payload=pid, append="21", reason=str(exc), weight=0))
    imp = body.improvement
    for name, change, reason in (
            ("wrong view", dict(view=header.pool), "seed or view"),
            ("invalid upper step", dict(ends=imp.ends[:-1]+(bytes(32),)), "delay end")):
        malformed = replace(body, improvement=replace(imp, **change))
        size, parts = availability(malformed.encode(), malformed.improvement, payloads, result.charged)
        invalid = replace(header, body_id=malformed.id, package_bytes=size, part_root=parts).mine(ids=p.ids)
        record_block(rec, key, invalid, malformed)
        try:
            replay(network, p, malformed.encode(), payloads, header=invalid.encode())
        except ValueError as exc:
            require(str(exc) == reason)
            cases.append(dict(case=name, block=invalid.id, reason=reason, weight=0))
    late = replace(header, time_ms=median(p.times, p.height)+DRIFT+1).mine(ids=p.ids)
    record_block(rec, key, late, body)
    try:
        replay(network, p, body.encode(), payloads, header=late.encode())
    except ValueError as exc:
        require(str(exc) == "block time")
        cases.append(dict(case="above median drift", block=late.id, reason=str(exc), weight=0))
    # A raw unit at the first loss is invisible to rounded endpoints.
    wrong = list(table.items)
    value, checks = wrong[0].child
    altered = value + (1 if rn(value + 1, 128) == rn(value, 128) else -1)
    wrong[0] = replace(wrong[0], child=(altered, checks))
    false = ItemTable(table.pairs, wrong)
    require(false.statistics() == table.statistics() and false.root != table.root)
    sibling = replace(body, items=tuple(wrong))
    size, parts = availability(sibling.encode(), sibling.improvement, payloads, result.charged)
    bad = replace(header, body_id=sibling.id, item_root=false.root, package_bytes=size, part_root=parts).mine(ids=p.ids)
    record_block(rec, key, bad, sibling)
    try:
        replay(network, p, sibling.encode(), payloads, header=bad.encode())
    except Mismatch as exc:
        cases.append(dispute_case(rec, bad.id, false, 0, exc.evidence))
    cases.append(dispute_case(rec, child.id, table, 0, table.dispute(child.id, 0)))
    require(len(cases) == 7 and cases[-2]["upheld"] and not cases[-1]["upheld"])
    return cases


def stage(network, parent, end, *, retry=False, progress=lambda *_: None):
    rec = Records()
    key = network.keys["producer"]
    p, blocks = parent, []
    registrations, mining = None, 0.0
    for h in range(parent.height + 1, end + 1):
        t = trials.open_trial(h, p.reset)
        if h in (1, 19):
            registrations = register(rec, network, p, replace(fixture(p.improvements), version=V2))
        payload, registered = registrations
        wires = [v[0] for v in registered.values()]
        regs = tuple(sorted(wires)) if h in (1, 19) else tuple(wires[:1]) if h in (2, 20) else ()
        body, train, score, payloads = Body(regs), None, None, {}
        if h == end:
            body, train, score = training(rec, p, landing(p), registrations)
            payloads[H("edit-payload", payload)] = payload
        result = replay(network, p, body.encode(), payloads, producer=key.account)
        mining += result.mining_seconds
        child = result.child
        header = child.header
        money = account(rec, result)
        require(record_block(rec, key, header, body) == child.id)
        path = trials.V6 + p.id + seq([header.encode()])
        require(ancestry(path, p, child.id) == [child.id])
        proofs = dict(ancestry=rec.transport(56, "Ancestry", path, ancestor=p.id, headers=[child.id]))
        typed = {digest: requested for digest, requested, _ in child.book.indexed()}
        absent = (1, key.account)
        keys = [typed[x["key"]] for x in money["changes"]] + [absent]
        proofs["balances"] = balances(rec, child, keys)
        row = dict(height=h, block=child.id, parent=p.id, body=header.body_id, state=header.state,
                   model=header.model, chainwork=child.chainwork, trial=asdict(t), improvement=train,
                   inputs=dict(registrations=[H("commit", r) for r in regs], transactions=[], payloads=list(payloads)),
                   settlement=money, proofs=proofs, verification=dict(checked=result.checked, work=result.work,
                   mode=child.delivery_mode, bytes=result.charged),
                   capacity=tuple(child.controller.capacity), delivery=asdict(child.delivery),
                   score_denominator=child.score_denominator, recovering=child.recovering,
                   undo=dict(parent_state=H("state", p.state), model=p.model.id, reset=p.reset,
                             improvements=p.improvements, last_target=p.target, chainwork=p.chainwork,
                             supply=p.supply, epoch_supply=p.opening, tail=int(p.tail), base_rate=p.base),
                   status="accepted" if train else "expired-unopened" if h >= 18 else "ordinary")
        if train:
            require(result.checked == 1544 and score["total"] == result.work)
            path = list_proof(train["admitted"], 0)
            verify_list(path, train["admitted"][0], train["registration_root"], 0, 1, 32)
            proofs["registration"] = rec.embedded("ListProof", path, index=0, count=1)
            row.update(scoring=score, model_change=patch(rec, p, child), vector=record_model(rec, child.model, p.model))
            row["negative"] = negatives(rec, network, child, body, payloads, result)
            row["malformed"] = dict(body=trials.V6+b"\x80\x00"+bytes(4), list_proof=path[2:],
                                    ledger_proof=ledger.proof(child.leaves, ledger.state_key(*absent))[:-1],
                                    dispute=result.table.dispute(child.id, 0)[:-1])
        blocks.append(row)
        p = child
    progress("01-retry" if retry else "02" if parent.height else "01", mining)
    pay = rewards.BLOCK_PAY
    expected_supply = {18: 18*pay + 385802, 36: 36*pay + (385802 if retry else 1157406)}
    require(p.chainwork == 8*end and p.supply == expected_supply[end])
    require(p.target == (8590 if retry else 17180))
    extra = dict(funded_exam=exam_vector(rec, network)) if parent.height else {}
    return p, rec.export(**extra, height=end, block=p.id, genesis=network.id, blocks=blocks, chainwork=p.chainwork,
                         improvements=p.improvements, last_target=p.target, supply=p.supply)


def exam_vector(rec, network):
    """Separate 05/08 execution vector. No input here belongs to the stage's work history."""
    key = network.keys["producer"]
    initial = 8000000
    book = ledger.Ledger({key.account: ledger.Account(initial, key.rule)},
                         Exams(network.catalog, synthetic_tokens))
    text, notice, provenance = b"Q"*167, b"private test only", V1+u8(0)+string("offline synthetic")
    source = Source("synthetic", "urn:fixture", "1", "CC0-1.0", "urn:fixture", blob_id(notice),
                    blob_id(provenance), blob_id(text), "verbatim")
    post = ExamPost(network.pool, 0, source, text, notice, provenance, synthetic_tokens(text.decode()), 0).priced(book.deposit_rate())
    salt = fixture_hash("exam-salt", key.account)
    trial = window(500, 501)
    rows = []

    def step(before, h, action):
        tx = transactions.Tx(NET, transactions.Participant(key.account, nonce=before.accounts[key.account].lanes[0]),
                             (action,), 500000, 0, h)
        signed = tx.signed(key)
        after, summary = transactions.settle(before, [signed], NET, h, trial=trial)
        receipt, = summary["receipts"]
        require(receipt[34] == 0 and before.total-after.total == summary["burn"])
        bundle = transactions.witness_bundle(signed)
        rec.put("Tx", "tx", tx.encode(), height=h, action=action.encode()[0])
        witness = rec.put("WitnessBundle", "tx-witness", bundle, tx=tx.id)
        wire = rec.transport(13, "SignedTx", signed, tx=tx.id, witness=witness)
        result = rec.transport(57, "Receipt", receipt, tx=tx.id)
        rows.append(dict(height=h, signed=wire, tx=tx.id, witness=witness, receipt=result,
                         roots=summary["roots"], units=summary["units"], burned=summary["burn"],
                         escrow=after.exams.escrow, balance=after.spendable(key.account)))
        return after, tx.id

    sealed, tid = step(book, 500, transactions.ExamSeal(network.pool, post.kind, post.digest(salt), post.deposit))
    sealed.begin(501, trial)
    opened, oid = step(sealed, 503, transactions.ExamOpen(tid, salt, post))
    failed, _ = step(sealed, 504, transactions.ExamOpen(tid, Z, post))
    require(failed.exams.novelty.novel(post) and not opened.exams.novelty.novel(post))
    view = opened.exams.view(trial)
    require(view.posts == (oid,))
    rec.put("View", "exam-view", view.wire, base=view.base, posts=view.posts)
    draw = Draw(Z, view)
    rec.put("Draw", "exam-items", draw.wire, seed=Z, pool=view.id, rows=len(draw.jobs))
    entry = post.derive()
    available = opened.spendable(key.account)
    opened.begin(618, window(500, 618))
    require(opened.spendable(key.account) == available+post.deposit)
    return dict(account=key.account, starting_balance=initial, trial=asdict(trial), seal=rows[0],
                agreement=rows[1], alternative_mismatch=rows[2], deposit=post.deposit, unlock=618,
                family=entry.family, problem=entry.problem, view=view.id, zero_seed_draw=draw.id)


def retarget_forks(network, progress):
    """Two deterministic histories of ordinary work blocks at different spacings."""
    tips = []
    for step, end in ((300000, 8), (1200000, 9)):
        p, mining = network.parent, 0.0
        for _ in range(end):
            result = replay(network, p, Body().encode(), producer=network.keys["producer"].account,
                            time_ms=p.times[-1]+step)
            p = result.child
            mining += result.mining_seconds
        tips.append(p)
        progress(f"retarget {step} ms", mining)
    require([tip.chainwork for tip in tips] == [92, 37])
    require(choose(tips, (0, network.id)) is tips[0])
    return [dict(step_ms=p.times[1]-p.times[0], height=p.height, chainwork=p.chainwork, work=p.work[-1],
                 block=p.id) for p in tips]


def traces(progress=lambda name, seconds: None):
    network = Network()
    one, first = stage(network, network.parent, 18, progress=progress)
    two, second = stage(network, one, 36, progress=progress)
    retry, branch = stage(network, network.parent, 36, retry=True, progress=progress)
    require(two.ids[:18] == retry.ids[:18] and two.ids[18] != retry.ids[18])
    winner = choose([two, retry], (0, network.id))
    other = retry if winner is two else two
    try:
        choose([two, retry], (18, other.ids[18]))
    except ValueError as exc:
        require(str(exc) == "finality-conflict")
    else:
        raise AssertionError("incompatible checkpoint")
    stale = two.ancestor(19).header
    try:
        stale.check_work(retry.ids[:19], retry.times[:19], retry.work[18])
    except ValueError as exc:
        require(str(exc) == "wrong-branch")
    else:
        raise AssertionError("cross-branch parent")
    branch["fork"] = jsonable(dict(
        first_difference=18, main=two.ids[18], retry=retry.ids[18],
        tie_winner=winner.id, conflicting_pin=other.ids[18],
        stale=dict(block=stale.id, selected_parent=retry.ids[18], reason="wrong-branch"),
        before_pin=checkpoint_action(18, 41, 17, proved_error=True),
        after_pin=checkpoint_action(18, 42, 18, proved_error=True),
        retarget=retarget_forks(network, progress)))
    return {"00-genesis.json": network.trace, "01.json": first, "02.json": second,
            "01-retry.json": branch}
