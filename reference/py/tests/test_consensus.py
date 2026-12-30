from dataclasses import replace
from hashlib import sha256
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import parameters, rewards
from reference.py.nacre_ref.consensus import (
    NET, WORK_PARAMETERS, Body, Bounty, Header, Pending, Transition, Trial, delay, difficulty, median,
    resolve_payload, solves, target, transition_field, window, work_hash, work_key, work_key_height,
)
from reference.py.nacre_ref.crypto import TestKey
from reference.py.nacre_ref.edits import fixture
from reference.py.nacre_ref.model import Model, TINY
from reference.py.nacre_ref.nbe import H, NONE, SOME, V1, V2, Z, Reader, root, seq, u8, u16, u64, u128
from reference.py.nacre_ref.parameters import PUZZLE, SPEC, encoded_rows, inventory, table
from reference.py.nacre_ref.scorer import Work
from reference.py.tests.checkpoints import fake_work
from reference.py.tests.training_vectors import Attempt


class ConsensusVectors(TestCase):
    def test_bounty_capacity(self):
        attempt = Attempt(Z, 2, 0, Z, Z)
        model = Model()
        cost = Work(model).bounty_reserve()
        bid = u8(7) * 32
        bounty = Bounty(bid, 2, 4 * cost)
        # Both commitments see the same effective parent. Only accepted edits consume slots.
        wires = []
        for i in range(2):
            key = TestKey(u8(2 * i + 1) * 32, u8(2 * i + 2) * 32)
            edit = fixture(i)
            _, _, wire = attempt.sign_commit(key, Z, edit.declaration(1), bid)
            wires.append(wire)
        winners = [attempt.check_commit(wire, TINY, {bid: bounty}) for wire in wires]
        with self.assertRaisesRegex(ValueError, "bounty work"):
            Bounty(bid, 2, 2 * cost - 1).accept(2, 0, winners[0], model, model, Z)
        for pos, winner in enumerate(winners):
            child, _ = fixture(pos).apply(model, 1, winner["declared"])
            bounty = bounty.accept(2, pos, winner, model, child, Z)
            assert bounty.tags[pos] == (u64(2) + u64(pos) + H("commit", wires[pos]) + winner["author"]
                                        + model.id + child.id + Z, 2 * cost)
            model = child
        with self.assertRaisesRegex(ValueError, "closed or full"):
            bounty.accept(2, 2, winners[0], model, model, Z)
        for unavailable in (bounty, Bounty(bid, 1, 4 * cost)):
            with self.assertRaisesRegex(ValueError, "closed or full"):
                attempt.check_commit(wires[0], TINY, {bid: unavailable})
        with self.assertRaisesRegex(ValueError, "unknown bounty"):
            attempt.check_commit(wires[0], TINY)

    def test_activation_bytes(self):
        proposal, migration, rules, model = (u8(i) * 32 for i in range(1, 5))
        minimum = 2**100 + 11
        assert transition_field(None) == NONE
        for outcome, artifact in ((0, None), (0, migration), (1, None), (1, migration), (3, None), (3, migration)):
            result = Transition(proposal, artifact, outcome, rules, model, minimum)
            wire = (u16(2) + proposal + (SOME + migration if artifact else NONE)
                    + u8(outcome) + rules + model + u128(minimum))
            assert result.encode() == wire and Transition.decode(wire) == result
            assert transition_field(result) == SOME + H("transition", wire)
            for bad in (wire[:-1], wire + NONE, wire[2:], wire[:-80], V1 + wire[2:]):
                with self.assertRaises(ValueError):
                    Transition.decode(bad)
        for outcome in (2, 4):
            with self.assertRaises(ValueError):
                Transition(proposal, None, outcome, rules, model, 1).encode()
        with self.assertRaises(ValueError):
            Transition.decode(u16(2) + proposal + SOME + migration + u8(2) + rules + model + u128(1))

    def test_parameter_table(self):
        rows = inventory()
        assert len(rows) == 176
        defaults = table()
        assert defaults == V1 + seq(encoded_rows(rows))
        assert defaults[:4] == bytes.fromhex("0100b001")
        encoded = encoded_rows(rows)
        assert sorted(set(encoded)) == encoded
        assert {k: sum(row[0] == k for row in encoded) for k in parameters.COUNTS} == {
            4: 20, 5: 18, 6: 56, 7: 29, 8: 29, 9: 3, 10: 11, 14: 10}
        overrides = dict(InitialWork=8, WorkMin=1, Segments=4, Steps=32, StampBits=8, FreeBits=1)
        assert PUZZLE == overrides
        for name, value in overrides.items():
            _, low, high, unit = rows[6, name]
            rows[6, name] = (value, low, high, unit)
        tiny = table(puzzle=PUZZLE)
        assert tiny == V1 + seq(encoded_rows(rows))
        assert len(defaults) == len(tiny) == 12084
        assert H("parameters", defaults).hex() == "5af0cb2bd871ba39bd4cb2f99af303bcd0772eefc1632dd7e403199ad9a9cb5c"
        assert H("parameters", tiny).hex() == "e9ae6e1acae25bbaf782ce82eaf57f818acde80db323bb404e9d113ab3dc92b9"
        for bad in (dict(Floor=1), dict(TickWork=8), dict(FreeBits=0), dict(InitialWork=8)):
            with self.assertRaises(ValueError):
                table(puzzle=bad)

    def test_outcome_profiles_equal_rust_vectors(self):
        from reference.py.nacre_ref.staging import settings
        fixtures = SPEC.parent / "crates" / "nacre-rules" / "tests" / "fixtures"
        prepared, active = (table(active=enabled) for enabled in (False, True))
        for raw, name in ((prepared, "default"), (active, "active")):
            assert raw == bytes.fromhex((fixtures / f"{name}-parameters.hex").read_text())
            assert len(raw) == 12084 and raw[:4] == bytes.fromhex("0100b001")
            assert len(settings(raw)) == 176
        before, after = settings(prepared), settings(active)
        assert {k for k in before if before[k] != after[k]} == {(5, "OutcomeEnabled"), (6, "Version")}
        tiny_active = table(puzzle=PUZZLE, active=True)
        assert H("parameters", tiny_active).hex() == "e8f28e0f87c6aa81c139276e3fb172c3b7ad14eb8c555132390797b1d9d67f14"
        assert settings(tiny_active)[5, "OutcomeEnabled"][0] == 1
        mixed = dict(after)
        mixed[5, "OutcomeEnabled"] = before[5, "OutcomeEnabled"]
        with self.assertRaises(ValueError):
            settings(V1 + seq(encoded_rows(mixed)))
        with self.assertRaisesRegex(ValueError, "mixed outcome profile"):
            parameters.validate(mixed)
        unsampled = dict(after)
        _, low, high, unit = unsampled[6, "SampleDenominator"]
        unsampled[6, "SampleDenominator"] = 64, low, high, unit
        with self.assertRaisesRegex(ValueError, "outcome sample settings"):
            settings(V1 + seq(encoded_rows(unsampled)))
        ordered = encoded_rows(before)
        with self.assertRaises(ValueError):
            settings(V1 + seq([ordered[1], ordered[0], *ordered[2:]]))
        with patch.object(parameters, "encoded_rows", return_value=ordered[:-1]):
            with self.assertRaisesRegex(ValueError, "parameter table shape"):
                table(active=True)

    def test_prepared_genesis_rejects_policy_one_pool(self):
        from copy import copy
        from reference.py.nacre_ref.exam import stage_fixture
        from reference.py.nacre_ref.network import Network
        from reference.py.nacre_ref.outcome import Family, Registry, policy1_pool

        network = Network()
        catalog = copy(network.catalog)
        raw = bytes.fromhex(catalog.fixture_records.items["Pool", catalog.id]["nbe"])
        registry = Registry((Family(0, enabled=True), *Registry.launch().families[1:]))
        policy_one = policy1_pool(raw, registry)
        catalog.id = H("exam-pool", policy_one)
        with self.assertRaisesRegex(ValueError, "version"):
            stage_fixture(catalog, lambda typ, digest: policy_one if typ == "Pool" else
                          bytes.fromhex(catalog.fixture_records.items[typ, digest]["nbe"]))

    def test_split_verification_constraints(self):
        source = parameters.document
        for field, value, invalid, reason in [
                ("SampleNumerator", 1, 33, "verification bounds"),
                ("Maturity", 100, 24, "verification bounds"),
                ("TrialBlocks", 18, 4, "trial bounds"),
                ("ReporterDenominator", 4, 2, "bond coverage"),
                ("ScoreBond", 1000000, 3, "bond coverage")]:
            def altered(i):
                raw = source(i).replace(f"| {field} | {value} |".encode(), f"| {field} | {invalid} |".encode())
                # The 07 index must still agree with its owner to reach the joint checks.
                return raw.replace(f"{field} {value}".encode(), f"{field} {invalid}".encode())

            with patch.object(parameters, "document", altered), self.assertRaisesRegex(ValueError, reason):
                inventory()

    def test_genesis_file_selectors_and_source(self):
        from reference.py.nacre_ref.network import Network

        net = Network()
        objects = {(row["type"], row["id"]): bytes.fromhex(row["nbe"]) for row in net.trace["objects"]}
        rules = Reader(objects["RuleSet", net.rules.hex()])
        rules.version()
        assert rules.take(32) == Z
        document = (SPEC / "README.md").read_bytes()
        assert rules.take(32) == H("upgrade-spec", document)
        formats = Reader(objects["Formats", rules.take(32).hex()])
        formats.version()
        assert formats.varint() == 16
        sources = [document]
        for i in range(16):
            expected = 9 if i == 10 else {1: 3, 2: 5, 3: 6, 4: 7, 14: 5}.get(i, 8)
            assert formats.uint(1) == i and formats.uint(2) == expected
            raw = parameters.document(i)
            assert formats.take(32) == H("format-definition", raw)
            sources.append(raw)
        assert formats.take(2) == NONE * 2
        formats.finish()
        assert net.trace["source_revision"] == sha256(b"".join(u64(len(raw)) + raw for raw in sources)).hexdigest()
        assert net.trace["source_revision"] == "8a3fd8df999432949c122f8cfecd65c3e2affd7099f0900560f588757ee02704"
        assert net.id.hex() == "3d22ed6954c21220bc6e97c4caae40921fa2e59889a34764843905929310cd7f"
        assert net.rules.hex() == "9eeca1ca1b3213de8b9bca359b7e58e414bacd2a497f3369f314b6ff950ef71a"
        genesis = Reader(objects["Genesis", net.id.hex()])
        genesis.version()
        genesis.take(16 + 64)
        assert genesis.take(32) == net.rules and genesis.take(32) == net.params
        reward = genesis.take(32)
        assert rules.take(32) == net.params
        rules.take(128)
        assert rules.take(32) == reward and rules.take(1) == NONE
        rules.finish()
        assert objects["RewardTable", reward.hex()][:3] == V2 + u8(2)
        assert net.parent.supply == net.parent.opening == net.parent.book.total == 0

    def test_puzzle_cannot_mask_changed_defaults(self):
        document = parameters.document

        def altered(i):
            raw = document(i)
            if i == 6:
                return raw.replace(b"| InitialWork | 6000000 |", b"| InitialWork | 6000001 |")
            return raw

        with patch.object(parameters, "document", altered):
            with self.assertRaisesRegex(ValueError, "fixture mismatch"):
                table(puzzle=PUZZLE)

    def test_trials(self):
        assert window(0, 1) == window(0, 18) == Trial(0, 1, 2, 5, 8, 18)
        assert window(9, 10) == window(9, 26) == Trial(0, 10, 11, 14, 17, 27)
        assert window(0, 19) == window(0, 36) == Trial(1, 19, 20, 23, 26, 36)
        assert window(18, 19).j == 0
        with self.assertRaises(ValueError):
            window(2**64 - 2, 2**64 - 1)
        assert [target([0], 17180, j) for j in (0, 1, 2, 3, 70)] == [17180, 8590, 4295, 4295, 4295]
        assert target([0, 26], 8590, 0) == 8590
        for period, demand in [(1, 8000), (2, 7000), (24, 7000)]:
            heights = [period*i for i in range(156)]
            assert target(heights[:-1], 8000, 0) == 8000
            assert target(heights, 8000, 0) == demand
            assert target(heights, 8000, 1) == max(4295, demand//2)
        assert median([0, 2, 1, 3], 3) == 2
        assert (100 - 94) * 1600 == 9600 >= 4295 + 8 * 640 == 9415
        assert (94 - 89) * 1600 == 8000 >= 4295 + 8 * 450 == 7895
        assert (94 - 96) * 1600 < 0 and 9600 < 17180 <= 9600 + 8000

    def test_split_registration(self):
        from reference.py.nacre_ref import consensus
        from reference.py.nacre_ref.nbe import u32
        height = 6049
        net = consensus.NET
        digest = H("fork-id", V1 + net + u64(height) + u8(1)*32 + u32(0))
        assert digest.hex() == "7e1d54f8e07432be5359d4c46ee22159e32cbb59fd5bb906621cdf55cc163c70"
        new = net[:4] + digest[:4]
        key = TestKey(u8(1)*32, u8(2)*32)
        trial = Attempt(Z, height, 3, Z, Z)
        declaration = fixture(0).declaration(height-1)
        old_wire = trial.sign_commit(key, Z, declaration)[2]
        split = replace(trial, net=new)
        new_wire = split.sign_commit(key, Z, declaration)[2]
        assert split.check_commit(new_wire, TINY)["author"] == key.account
        with self.assertRaises(ValueError):
            split.check_commit(old_wire, TINY)
        assert trial.check_commit(old_wire, TINY)["author"] == key.account
        with self.assertRaises(ValueError):
            trial.check_commit(new_wire, TINY)

    def test_work_and_delay(self):
        for step, expected in ((300000, 16), (600000, 8), (1200000, 4), (0, 16)):
            times = [i*step for i in range(241)]
            assert difficulty(times[:1], 0) == difficulty(times[:-1], 8) == 8
            assert difficulty(times, 8) == expected
            assert difficulty(times, 6000000, None) == expected * 750000
        low, high = WORK_PARAMETERS["WorkMin"], WORK_PARAMETERS["WorkMax"]
        assert difficulty([0]*241, high, None) == high
        assert difficulty([1200000*i for i in range(241)], low, None) == low
        assert difficulty([0], 0, None) == 6000000
        for work in (8, 6000000, high):
            threshold = 2**64 // work
            assert solves(u64(threshold-1)+b"\xff"*24, work)
            assert not solves(u64(threshold)+bytes(24), work)
        assert solves(b"\xff" * 32, 1)
        start, ends, domain = delay(5, Z)
        x = H("draw-input", start)
        for i in range(128):
            x = H("draw-step", V1 + x)
            if (i + 1) % 32 == 0:
                assert x == ends[i // 32]
        assert domain[-32:] == x and len(V1+seq(ends)) == 131
        assert Body().encode() == u16(6)+bytes(5)
        for bad in (V1+bytes(5), V2+bytes(4), V2+bytes(6), V2+b"\x80"+bytes(5), V2+bytes([17])):
            with self.assertRaises(ValueError):
                Body.decode(bad)
        with self.assertRaises(Pending):
            resolve_payload({}, Z)
        with self.assertRaisesRegex(Pending, "payload hash"):
            resolve_payload({Z: b"changed"}, Z)

    def test_work_epoch_keys(self):
        ids = [u128(i) * 2 for i in range(4097)]
        with self.assertRaisesRegex(ValueError, "work height"):
            work_key_height(0)
        for height, at in ((1, 0), (1984, 0), (2048, 0), (2049, 1984),
                           (4032, 1984), (4096, 1984), (4097, 4032)):
            assert work_key_height(height) == at
            assert work_key(ids[:height], height) == ids[at]
        replaced = ids.copy()
        replaced[2048] = b"\xfe" * 32
        assert work_key(replaced[:2049], 2049) == work_key(ids[:2049], 2049)
        replaced[1984] = b"\xff" * 32
        assert work_key(replaced[:2049], 2049) != work_key(ids[:2049], 2049)
        replaced[1984] = None
        with self.assertRaisesRegex(Pending, "missing work ancestry"):
            work_key(replaced[:2049], 2049)

    def test_randomx_header_boundary(self):
        ids = [u128(i) * 2 for i in range(2049)]
        times = tuple(600000 * i for i in range(len(ids)))
        empty = root(())
        producer = TestKey(b"a"*32, b"b"*32)
        sample = Header(NET, ids[0], len(ids), ids[-1], 600000 * len(ids), 8, producer.account,
                        Z, Z, Z, Z, Z, Z, 0, empty, empty, empty, 0, empty, 0, 17180, 0, Z, 0)
        # The pinned engine is wired in: the boundary returns the adapter's 32 bytes for the parent-branch key.
        from reference.py.nacre_ref import randomx
        with randomx.LightVm(ids[1984]) as vm:
            assert work_hash(ids[1984], sample.encode()) == vm.hash(sample.encode())
        # A checked post-epoch header binds the selected ancestor, even when
        # the rival history claims the same genesis and immediate parent IDs.
        mined = sample.mine(ids=ids)
        mined.check_work(ids, times, 8)
        rival = ids.copy()
        rival[1984] = b"\xff"*32
        with self.assertRaisesRegex(ValueError, "block work"):
            mined.check_work(rival, times, 8)
        with patch("reference.py.nacre_ref.consensus._randomx_work_hash", return_value=b"short"):
            with self.assertRaisesRegex(ValueError, "work hash output"):
                work_hash(ids[1984], sample.encode())

        threshold = 2**64 // 8

        def result(key, wire):
            passed = key == ids[1984] and wire[-16:] == u128(1)
            return u64(threshold - int(passed)) + b"\xff"*24

        with patch("reference.py.nacre_ref.consensus._randomx_work_hash", side_effect=result) as engine:
            for h in (sample, replace(sample, item_count=1544, item_root=Z)):
                mined = h.mine(producer, ids=ids)
                assert mined.nonce == 1 and mined.id == H("block-header", mined.encode())
                wire = mined.encode()
                assert len(wire) == 591
                assert wire[:2] == u16(6) and wire[-16:] == u128(1)
                mined.check_work(ids, times, 8)
                engine.assert_called_with(ids[1984], wire)
            calls = engine.call_count
            for wrong, reason in ((replace(mined, work=9), "block work"),
                                  (replace(mined, time_ms=median(times, len(times)-1)), "block time"),
                                  (replace(mined, parent=Z), "wrong-branch")):
                with self.assertRaisesRegex(ValueError, reason):
                    wrong.check_work(ids, times, 8)
            assert engine.call_count == calls
            rival = ids.copy()
            rival[1984] = b"\xff" * 32
            with self.assertRaisesRegex(ValueError, "block work"):
                mined.check_work(rival, times, 8)
            engine.assert_called_with(rival[1984], mined.encode())

    def test_preflight_and_switch(self):
        from reference.py.nacre_ref.upgrade import Caps, migration
        old, new = Caps(), Caps(rate=(1, 1), target=(4295, 17180))
        assert new.admits(1, 17180)
        assert not new.admits(2, 17180) and not new.admits(1, 20000)
        worst = 131437182843904
        layouts = ((worst, 4), (worst, 4))
        assert migration(old, new, layouts, 4096, 0, actual_pair=2*worst) is None
        work, d, raw = migration(old, new, layouts, 4095, 16)
        charged = work + 2*worst + 2**30
        assert work == 267271338457088 and new.work - work == 452728661542912
        assert charged + 16339945549728 == 546486723436448
        for extra in (0, 1):
            assert new.fits(new.work + extra, d + 1, raw + 8) == (extra == 0)
        # A protected filing survives the switch, reserve the maximum once.
        jobs = (16339945549728, 14000000000000)
        for extra in (0, 1):
            bound = Caps(work=charged + max(jobs) - extra)
            check = migration(old, bound, layouts, 4095, 16, historical_jobs=jobs)
            assert check == (None if extra else (work, d, raw))
        tight = Caps(work=charged-1)
        assert migration(old, tight, layouts, 4095, 16) is None
        assert migration(old, tight, layouts, 4095, 16, actual_pair=2*worst-1) == (work-1, d, raw)

    def test_predecessor_staging(self):
        from reference.py.nacre_ref.upgrade import Stage
        shared = (24, Z, 1048577, 1)
        a, b = [(24, u8(i)*32, 100, 1) for i in (1, 2)]
        stage = Stage((1048777, 3, 4))
        stage.visit([shared, a], {})  # Later action rolls back.
        live = stage.visit([shared, b], {})
        assert len(live) == 2 and len(stage.attempted) == 3
        with self.assertRaisesRegex(ValueError, "block cap"):
            stage.visit([(24, u8(3)*32, 1, 1)], live)
        with self.assertRaisesRegex(ValueError, "proposal cap"):
            Stage((1048776, 3, 4)).visit([shared, a, b], {})
        with self.assertRaises(Pending):
            Stage().visit([(28, Z, None, None)], {})
        assert Stage().visit([(33, Z, 54118, 2)], {}, active={(33, Z): 54118}) == {}
        assert Stage().visit([], {(33, Z): 54118}, active={(33, Z): 54118}) == {}
        for kind, version in ((27, 1), (28, 3), (33, 1), (60, 1)):
            with self.assertRaisesRegex(ValueError, "predecessor"):
                Stage().visit([(kind, Z, 32, version)], {})

    @fake_work()
    def test_activation_reset_and_migration(self):
        from reference.py.nacre_ref.exam import evaluate
        from reference.py.nacre_ref.replay import Activation, replay, _replay as fixture_replay
        from reference.py.nacre_ref.verification import ItemTable
        from reference.py.tests.checkpoints import advance, funded, network
        net = network()
        parent = advance(funded(), 5)
        key = net.keys["producer"]
        edit = fixture(0)
        improved = edit.apply(parent.model, parent.height, edit.declaration(parent.height))[0]
        for outcome in (1, 3):
            tx = Transition(Z, None, outcome, parent.rules, parent.model.id, parent.minimum)
            from reference.py.nacre_ref.upgrade import rejection_digest
            split = rejection_digest(parent, tx.proposal) if outcome == 3 else None
            activation = Activation(tx, split=split)
            body = Body(transition=H("transition", tx.encode()))
            child = fixture_replay(net, parent, body.encode(), producer=key, fixture_activation=activation).child
            assert (child.net != parent.net) == (outcome == 3)
            assert child.reset == 6 and child.improvements == 0 and not child.registrations
            assert window(child.reset, 7) == Trial(0, 7, 8, 11, 14, 24)
            assert child.header.item_count == 0 and child.header.score_auth is None
            with self.assertRaisesRegex(ValueError, "scheduled activation"):
                fixture_replay(net, parent, Body().encode(), producer=key, fixture_activation=activation)
            with self.assertRaisesRegex(ValueError, "scheduled activation"):
                replay(net, parent, body.encode(), producer=key)
        for candidate in (parent.model, improved):
            successor = u8(7)*32
            tx = Transition(Z, Z, 0, successor, candidate.id, min(candidate.size, parent.minimum))
            activation = Activation(tx, candidate, 3, 1048704, stage=(1, 1, 1))
            pair, = activation.comparisons(parent, parent.net)
            assert pair.draw.pool == net.pool and pair.number == 0
            columns = [evaluate(pair.draw, m)[0] for m in (parent.model, candidate)]
            table = ItemTable.build([pair], [columns])
            body = Body(transition=H("transition", tx.encode()), items=tuple(table.items))
            result = fixture_replay(net, parent, body.encode(), producer=key, fixture_activation=activation)
            child = result.child
            assert child.rules == successor and child.model.id == candidate.id
            assert child.target == parent.target and child.successes == parent.successes
            assert result.minted == rewards.BLOCK_PAY and result.gross == child.header.gain == 0 and child.header.item_count == 1544
            assert child.header.bond == 0 and child.reset == child.height
            assert result.checked == 1544 and result.work == 12017850915456
            if candidate is improved:
                # The reverse transformation has negative D. Failed migration still pays both evaluations.
                tx = Transition(Z, Z, 1, child.rules, child.model.id, child.minimum)
                failure = Activation(tx, parent.model, 3, 1048704, stage=(1, 1, 1))
                pair, = failure.comparisons(child, child.net)
                columns = [evaluate(pair.draw, m)[0] for m in (improved, parent.model)]
                rows = ItemTable.build([pair], [columns])
                body = Body(transition=H("transition", tx.encode()), items=tuple(rows.items))
                r = fixture_replay(net, child, body.encode(), producer=key, fixture_activation=failure)
                assert r.child.model.id == improved.id and r.work == result.work and r.minted == rewards.BLOCK_PAY

    def test_signaling(self):
        from reference.py.nacre_ref.upgrade import compatible_work, signal_mask, tally, threshold
        a, b = Z, u8(1)*32
        mask = signal_mask({0: a, 1: a}, {0: a, 1: b})
        assert mask == 1
        votes = tally({0: a, 1: b}, {}, [(1, 90), (0, 10)], mask)
        assert votes == {a: (90, 100), b: (0, 100)}
        assert threshold(votes[a]) and not threshold(votes[b]) and not threshold((0, 0))
        assert not threshold((89, 100))
        with self.assertRaises(ValueError):
            tally({0: a, 1: b}, votes, [(2, 1)], mask)
        old = inventory()
        assert compatible_work(old, old)
        for name in ("Median", "BlockDrift", "BlockMillis", "WorkWindow", "InitialWork", "WorkMin", "WorkMax"):
            key = 6, name
            val, low, high, unit = old[key]
            assert not compatible_work(old, old | {key: (val+1, low, high, unit)})
        gain = 6, "Floor"
        assert compatible_work(old, old | {gain: (4296, *old[gain][1:])})

    def test_vote_postings_at_work_boundaries(self):
        from reference.py.nacre_ref import upgrade
        from reference.py.nacre_ref.ledger import Account, Ledger
        from reference.py.nacre_ref.nbe import string, u32
        author, rules, successor = (u8(i)*32 for i in (3, 4, 5))
        initial = 40000000000
        before = Ledger({author: Account(initial)})

        def post(book, bit, timeout=4033):
            data = (V1 + u8(1) + string("test") + Z + rules + successor + NONE
                    + seq([Z, successor]) + u8(bit) + u64(2017) + u64(timeout) + u32(1))
            upgrade.install(book, author, 1, rules, data)
            return H("proposal", data)

        pid = post(before, 0)
        assert before.total == initial and not upgrade.started(before)
        before.begin(2017, None)
        assert upgrade.started(before) == {0: pid}
        for votes, burn in (([], True), ([(0, 100)], True), ([(1, 10), (0, 90)], False)):
            book = before.copy()
            upgrade.finish(book, 4032, votes, 1)
            assert not book.proposals and book.upgrade_receipts[pid] == V1+u64(4032)+pid+u8(1)
            assert book.total == initial
            expected = upgrade.PRINCIPAL if burn else 0
            assert book.begin(4033, None) == expected
            assert not book.values and book.spendable(author) == initial-expected
            assert book.begin(4034, None) == 0
            with self.assertRaises(ValueError):
                post(book, 0)
        book = Ledger({author: Account(initial)})
        ids = [post(book, bit) for bit in (0, 1)]
        book.begin(2017, None)
        upgrade.finish(book, 4032, [(3, 90), (0, 10)], 3)
        locked, = book.proposals.values()
        assert locked.id == min(ids) and locked.lock == 4033 and locked.activation == 6049
        assert locked.yes == locked.total == 0 and locked.refunded
        assert book.upgrade_receipts[max(ids)][-1] == 2 and not upgrade.started(book)
        assert book.begin(4033, None) == 0 and book.total == initial and len(book.values) == 1
        with self.assertRaises(ValueError):
            upgrade.activate(book, 6049, None)
        upgrade.activate(book, 6049, Transition(locked.id, None, 0, successor, Z, 0))
        assert not book.proposals and not book.values and book.spendable(author) == initial
        assert upgrade.proposal_state(book, successor) == V1+successor+NONE
        # Early refund remains a live proposal and cannot pay or burn again.
        book = Ledger({author: Account(initial)})
        post(book, 0, 6049)
        book.begin(2017, None)
        upgrade.finish(book, 4032, [(1, 1), (0, 9)], 1)
        assert book.begin(4033, None) == 0 and book.proposals[0].refunded
        upgrade.finish(book, 6048, [], 1)
        assert not book.proposal_due and book.spendable(author) == initial

    @fake_work()
    def test_time_and_work_bounds_from_wire(self):
        from reference.py.nacre_ref.consensus import DRIFT
        from reference.py.nacre_ref.replay import replay
        from reference.py.tests.checkpoints import network
        net = network()
        p, producer = net.parent, net.keys["producer"]
        body = Body().encode()
        header = replay(net, p, body, producer=producer, time_ms=p.times[-1]+DRIFT).child.header
        assert Header.decode(header.encode()) == header
        for changes, error in ((dict(time_ms=p.times[0]), "block time"),
                               (dict(time_ms=p.times[0]+DRIFT+1), "block time"),
                               (dict(parent=Z), "wrong-branch"), (dict(work=9), "block work")):
            mined = replace(header, **changes).mine()
            with self.assertRaisesRegex(ValueError, error):
                replay(net, p, body, header=mined.encode())
