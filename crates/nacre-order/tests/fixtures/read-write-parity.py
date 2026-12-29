"""Regenerate the read/write replay conformance fixture from the Python reference.

Run from the repository root with the reference Python environment and an
existing offline nacre-randomx build. NACRE_RANDOMX_LIB overrides its location.
"""
from dataclasses import replace
from pathlib import Path
from struct import pack
from types import SimpleNamespace
from unittest.mock import patch

from reference.py.nacre_ref import admission, capacity, market, upgrade, verification
from reference.py.nacre_ref.catalog import ExamPost, Source
from reference.py.nacre_ref.consensus import Accepted, Body, Improvement, Pending, Transition
from reference.py.nacre_ref.crypto import TestKey
from reference.py.nacre_ref.edits import fixture
from reference.py.nacre_ref.exam import check_history
from reference.py.nacre_ref.model import Model, PRODUCTION, TINY
from reference.py.nacre_ref.nbe import H, V1, V2, Z, blob, root, seq, u8, u16, u32, u64, u128
from reference.py.nacre_ref.replay import BranchIndex, availability, replay
from reference.py.nacre_ref.staging import _candidate, _candidate_inventory, _edges
from reference.py.nacre_ref.transactions import ExamOpen, ExamSeal, Participant, Tx
from reference.py.tests.checkpoints import funded, network
from reference.py.tests.test_coverage import Wire
from reference.py.tests.test_mined_replay import authority, commitment, restamp, threshold_commit
from reference.py.tests.test_verification import PaidScoreHistory, SplitVerification


def rejected(fn, reason, error=ValueError):
    try:
        fn()
    except error as failure:
        assert reason in str(failure), failure
    else:
        raise AssertionError(reason)


def items():
    SplitVerification.setUpClass()
    table = SplitVerification.table
    pair, = table.pairs
    item = table.items[1512]
    altered = replace(item, after_ids=(int(item.after_ids[0] == 0), *item.after_ids[1:]))
    _, _, guard = pair.draw.jobs[item.position]
    check_history(pair.draw, item.position, altered.after_ids, altered.child)
    scorers = pair.scorers()
    assert pair.matches_committed(item, scorers)
    assert not pair.matches_committed(altered, scorers)
    raw = item.encode()
    outside = raw[:34] + u32(154880) + raw[38:]
    rejected(lambda: verification.ItemResult.read(verification.Reader(outside)), "guard history")
    return (pair.draw.id + pair.before.id + pair.after.id + blob(guard)
            + blob(raw) + pair.digest(item) + blob(altered.encode()) + pair.digest(altered)
            + blob(outside))


def registrations():
    net = network()
    p = net.parent
    author, producer = net.keys["author-a"], net.keys["producer"]
    row = commitment(p, author, replace(fixture(0), version=V2))
    bad_rule = threshold_commit(row, [author], 2)
    wide_rule = threshold_commit(row, [author, net.keys["author-b"]], 1)
    wide_sponsor = threshold_commit(row, [author, net.keys["author-b"]], 1, sponsored_author=producer)
    mode, dst, expected = row.declared.uses[0]
    assert mode == 1
    src = replace(dst, axes=tuple((lo + 1, hi + 1) for lo, hi in dst.axes))
    declared = replace(row.declared, rebase=True, uses=((0, src, expected), (1, dst, expected)),
                       raw=V2 + u8(1) + u64(expected) + seq(()) + seq(
                           u8(mode) + region.encode() + u64(expected)
                           for mode, region in ((0, src), (1, dst))))
    rebase = restamp(replace(row, declared=declared, hidden=Z))
    rebase = replace(rebase, auth=authority(author, p.net, "commit-sign", rebase.core, initial=True))
    ordinary = replay(net, p, Body().encode(), producer=producer).child.header.encode()
    cases = []
    malformed = (replace(row, auth=V1 + bytes((0, 1, 3)) + Z + bytes(1)),
                 replace(row, auth=V1 + u8(3) + blob(u8(2) + bytes(33))
                         + blob(bytes(3374)) + bytes(2)),
                 replace(row, auth=b""), replace(row, auth=row.auth + bytes(1)),
                 replace(row, sponsor=b""))
    for candidate in (row, *malformed, replace(row, auth=row.auth[:-1] + u8(row.auth[-1] ^ 1)),
                      rebase, bad_rule):
        wire = Body((candidate.encode(),)).encode()
        try:
            child = replay(net, p, wire, producer=producer).child
            assert len(child.registrations) == int(candidate == row)
            cases.append(u8(len(child.registrations)) + blob(wire) + blob(child.header.encode()))
        except ValueError:
            assert candidate in malformed
            cases.append(u8(2) + blob(wire) + blob(b""))
    raw_rebase, valid = rebase.encode(), row.encode()
    assert raw_rebase < valid
    wire = Body((raw_rebase, valid)).encode()
    child = replay(net, p, wire, producer=producer).child
    assert tuple(entry.commit.id for entry in child.registrations) == (row.id,)
    cases.append(u8(1) + blob(wire) + blob(child.header.encode()))
    activation = H("transition", Transition(Z, None, 1, p.rules, p.model.id, p.minimum).encode())
    raw = Body(transition=activation).encode()
    rejected(lambda: replay(net, p, raw, producer=producer), "scheduled activation")
    return blob(ordinary) + seq(cases) + blob(raw) + blob(wide_rule.encode()) + blob(wide_sponsor.encode())


def exam_frames():
    net = network()
    author = net.keys["author-a"]
    source = Source("", "", "", "", "", Z, Z, Z, "")
    post = ExamOpen(Z, Z, ExamPost(net.pool, 0, source, b"", b"", b"", (), 0))
    seal = ExamSeal(net.pool, 0, Z, 0)
    txs = [Tx(net.parent.net, Participant(author.account, 0, i), (action,), 500000, 0, 80)
           for i, action in enumerate((post,) * 4 + (seal,) * 4 + (post,))]
    signed = [tx.signed(author) for tx in txs]
    exact = Body(transactions=tuple(signed[:8])).encode()
    assert len(Body.decode(exact).transactions) == 8
    prefix_len = len(txs[-1].encode()) - len(post.encode()) + 2
    excess = u16(6) + b"\0" + seq((*signed[:8], signed[-1][:prefix_len]))
    rejected(lambda: Body.decode(excess), "exam attempt limit")
    return blob(exact) + blob(excess)


def package_and_plan():
    PaidScoreHistory.setUpClass()
    try:
        p, body = PaidScoreHistory.p, PaidScoreHistory.body
        header = PaidScoreHistory.good.child.header
        index = BranchIndex(p)
        wire = body.encode()
        with patch.object(verification.secrets, "randbelow", return_value=1):
            first = index.stage(PaidScoreHistory.net, p, wire, PaidScoreHistory.payloads, header=header.encode())
        stored = index.private_state()
        reopened = BranchIndex.resume(p, stored)
        with patch.object(verification.secrets, "randbelow", side_effect=AssertionError("redraw")):
            second = reopened.stage(PaidScoreHistory.net, p, wire, PaidScoreHistory.payloads, header=header.encode())
            assert first.checked_positions == second.checked_positions == stored["samples"][header.id]
            assert reopened.stage(PaidScoreHistory.net, p, wire, PaidScoreHistory.payloads, header=header.encode()) is second
            uncached = BranchIndex.resume(p).stage(PaidScoreHistory.net, p, wire, PaidScoreHistory.payloads, header=header.encode())
            assert uncached.checked == 1544
        # Keep the scored prefix and an intentionally absent row list. These
        # authenticated bounds must be decided before attempting any row read.
        prefix = replace(body, items=()).encode()[:-1]
        short = prefix + b"\x88\x0c"
        base = replace(header, body_id=H("block-body", short))
        detached = sum(map(len, PaidScoreHistory.payloads.values()))
        bad_count = replace(base, item_count=3088, package_bytes=len(short) + detached)
        bad_length = replace(base, package_bytes=len(short) + detached - 1)
        for candidate, reason in ((bad_count, "item count"), (bad_length, "availability length")):
            rejected(lambda: Body.decode(short, header=candidate), reason)
        prefix = Body().encode()[:5] + bytes((1,))
        wire = prefix + bytes((65 << 20) + 1 - len(prefix))
        with patch.object(Improvement, "read", side_effect=AssertionError("read improvement")):
            rejected(lambda: Body.decode(wire, body_limit=66 << 20, landing_limit=65 << 20), "body bytes")
        packed = blob(header.encode()) + header.id + seq(map(u64, first.checked_positions))
        packed += blob(short) + blob(bad_count.encode()) + blob(bad_length.encode())
    finally:
        PaidScoreHistory.doClassCleanups()

    segments = (bytes((31,)) * ((1 << 20) - 13), bytes((12,)) * 29)
    raw = b"test body"
    payloads = {H("edit-payload", data): data for data in segments}
    reveals = [admission.Reveal(network().parent.net, Z, 1, 0, Z, Z, Z, Z,
                                H("edit-payload", data), len(data), 0, V1 + bytes(3)).encode()
               for data in (*segments, segments[0])]
    improvement = SimpleNamespace(edits=tuple(Accepted(wire, 0, 0, 0, Z) for wire in reveals))
    parts = {key: (data[:7], data[7:]) for key, data in payloads.items()}
    total, digest = availability(raw, improvement, parts, 3 << 20)
    assert (total, digest) == availability(raw, improvement, payloads, 3 << 20)
    return packed + seq(map(blob, reveals)) + u64(total) + digest + exam_frames()


def service():
    Wire.setUpClass()
    try:
        wire = Wire()
        p = funded(amount=400_000_000_000)
        stake = market.MarketAction(25, u8(1) + u128(market.BOND) + u64(20))
        p = wire.send(p, wire.a, stake, stake).child
        old, new = p.book.stakes
        signing = TestKey(bytes([9])*32, bytes([10])*32)
        keys = wire.b.public[-32:] + u8(9) + bytes(31+1152) + bytes([17])*32 + blob(signing.public)
        p = wire.send(p, wire.a, market.MarketAction(51, keys+old)).child
        tab = market.MarketAction(36, wire.a.account+u128(5_000_000)+u64(40)+blob(wire.b.public))
        anchor = wire.send(p, wire.b, tab).child
        tid, = anchor.book.tabs
        p = wire.send(anchor, wire.a, market.MarketAction(52, keys+new)).child
        total = V1+p.net+tid+u64(1)+u128(5)
        redeem = market.MarketAction(38, total+blob(wire.b.witness(p.net, "tab-total", total)))
        p = wire.send(p, wire.a, redeem).child
        settled = p.book.copy()
        del settled.stakes[new]
        settled.remove(8, new)
        removed = settled.copy()
        del removed.stakes[old]
        removed.remove(8, old)
        jobs = market.historical_jobs(p, settled, p.height + 1)
        assert jobs and not market.historical_jobs(p, removed, p.height + 1)
        maximum = max(jobs)
        market.check_historical_service(p, settled, p.height + 1, maximum)
        rejected(lambda: market.check_historical_service(p, settled, p.height + 1, maximum - 1), "historical service work")
        market.check_historical_service(p, removed, p.height + 1, maximum - 1)
        def eligible_stakes(book, h):
            return {book.providers[tab.provider].provider.stake for tab in book.tabs.values()
                    if tab.deposit and h < tab.expiry and market.active(book, tab.provider, h)}

        def entries(book, *, eligible=None, spaces=(8,)):
            return seq(u8(space) + key + blob(body) for (space, key), body in sorted(book.values.items())
                       if space in spaces and (eligible is None or key in eligible))

        heights = range(p.height, -1, -1)
        history = seq(entries(p.ancestor(h).book, eligible=eligible_stakes(p.ancestor(h).book, h))
                      for h in heights)
        selection = u128(maximum) + old + u64(p.height) + history + entries(settled) + entries(removed)
        market_rows = seq(u64(h) + entries(p.ancestor(h).book, spaces=(8, 12, 16))
                          + seq(sorted(eligible_stakes(p.ancestor(h).book, h))) for h in heights)
        return selection, market_rows
    finally:
        Wire.doClassCleanups()


def migration_model():
    fields = {}
    chunks = []
    for name, offset, value in (("embed_tokens.weight", 0, 1.0), ("norm.weight", 1, 2.0), ("lm_head.weight", 0, 4.0)):
        ordinal = TINY.ordinals[name]
        elements = TINY.layout[ordinal].length(0)
        field = bytearray(elements * 4)
        word = pack("<f", value)
        field[4*offset:4*(offset + 1)] = word
        fields[ordinal, 0] = bytes(field)
        chunks.append(H("chunk", fields[ordinal, 0]) + u32(elements) + u32(offset) + word)
    candidate = Model(TINY, fields)
    count = capacity.scoring_coefficients(candidate)
    assert count == 2
    return blob(candidate.manifest) + u64(count) + seq(sorted(chunks))


def manifests():
    raw = Model(PRODUCTION).manifest
    ident = H("manifest", raw)
    artifact = V1 + Z + ident + Z + Z + root(()) + u64(len(raw)) + u64(1) + u8(0)
    objects = {(45, Z): artifact, (17, ident): raw}
    upgrade.Stage().visit([(17, ident, len(raw), 2)], {})
    assert not tuple(_edges(17, raw))
    rejected(lambda: tuple(_edges(17, b"\x03\0" + raw[2:])), "version")
    rejected(lambda: _candidate_inventory(objects, Z, Z, ident, TINY), "comparison profile")
    inventory = _candidate_inventory(objects, Z, Z, ident, PRODUCTION)
    rejected(lambda: _candidate(objects, inventory), "comparison scorer", Pending)
    objects[45, Z] = artifact[:-1] + u8(1)
    rejected(lambda: _candidate_inventory(objects, Z, Z, ident, PRODUCTION), "")
    return ident + blob(artifact) + migration_model()


if __name__ == "__main__":
    historical_service, service_anchors = service()
    sections = (items(), registrations(), package_and_plan(), historical_service, manifests(), service_anchors)
    Path(__file__).with_suffix(".nbe").write_bytes(seq(map(blob, sections)))
