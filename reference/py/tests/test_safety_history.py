from contextlib import nullcontext
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import capacity, market, parameters, rewards, safety, service, transactions, upgrade
from reference.py.nacre_ref.catalog import Catalog, SafetyCatalog
from reference.py.nacre_ref.consensus import (Accepted, CoveragePage, NET, Pending, SafetyBody, SafetyHeader, V7, V8,
                                            difficulty, puzzle_values, work_hash)
from reference.py.nacre_ref.edits import repair_minimum
from reference.py.nacre_ref.crypto import TestKey
from reference.py.nacre_ref.guards import fixture_text
from reference.py.nacre_ref.history import (LandingFact, Release, ReleaseIndex, Unavailable, advance_releases,
                                            authenticate_landing, recover_model, retain_service_releases)
from reference.py.nacre_ref.ledger import Ledger
from reference.py.nacre_ref.model import Model, PRODUCTION, TINY
from reference.py.nacre_ref.nbe import H, NONE, Reader, V1, Z, blob, list_branch, option, seq, u8, u16, u32, u64, u128
from reference.py.nacre_ref.network import Network
from reference.py.nacre_ref.node_stream import local_reservations
from reference.py.nacre_ref.proofs import ComparisonProofs, safety_item_location
from reference.py.nacre_ref.records import Records
from reference.py.nacre_ref.replay import (ArchivedBlock, BranchIndex, PermanentTest, SafetyItem, SafetyItemTable, _draw_safety_sample,
                                          _valid_safety_sample, availability, check_coverage, coverage_key,
                                          coverage_supplement, merge_coverage, replay, start_block)


def release(height):
    return Release(NET, u64(height) + bytes(24), height, Z)


def advance(index, through, *, cuts=None, open_since=None):
    for height in range(index.latest.height + 1, through + 1):
        index = index.advance(release(height), (cuts or {}).get(height, ()), open_since=open_since)
    return index


class ServiceAnchor:
    def __init__(self, index):
        self.release_index = index
        self.height = index.latest.height

    def ancestor(self, height):
        row = release(height)
        return SimpleNamespace(net=row.net, id=row.block, model=SimpleNamespace(id=row.model))


class SafetyHistory(TestCase):
    @classmethod
    def setUpClass(cls):
        records = Records()
        stored = Catalog(records)

        def raw(kind, digest):
            return bytes.fromhex(records.items[kind, digest]["nbe"])

        cls.catalog = SafetyCatalog.from_checked(stored, raw("Pool", stored.id), raw("Suites", stored.suites))
        # The production founding takes the text Pool 4 policy 3, the tiny profile policy 2.
        cls.text_catalog = SafetyCatalog.from_fixture(Catalog(Records(), policy=3))

    def founding_catalog(self, profile):
        return self.text_catalog if profile == PRODUCTION else self.catalog

    def test_founding_profiles(self):
        document = b"# Founding report\n"
        definitions = tuple(f"# Definition {i}\n".encode() for i in range(16))
        source = sha256(b"".join(u64(len(raw)) + raw for raw in (document, *definitions))).digest()
        pins = set()
        for profile in (TINY, PRODUCTION):
            money = dict(parameters.FOUNDING_MONEY)
            # Each profile takes only the bound money; another pledge is no founding table.
            with self.assertRaisesRegex(ValueError, "founding money value"):
                parameters.founding_table(tiny=profile == TINY, money=money | {'AuthorPledge': 4500000})
            table = parameters.founding_table(tiny=profile == TINY, money=money)
            settings = parameters.decode(table, founding=True)
            self.assertEqual(len(settings), 193)
            self.assertEqual(table[:4], bytes.fromhex("0100c101"))
            self.assertEqual(settings[parameters.OUTCOME_FLAG][0], 0)
            self.assertEqual(settings[parameters.BLOCK_VERSION][:3], (8, 8, 8))
            network = Network.founding(document, definitions, table, profile, catalog=self.founding_catalog(profile),
                                       net=u32(profile.tag + 1) + u32(0), time_ms=1800000000000,
                                       source_revision=source)
            pins.add(network.id)
            self.assertEqual(network.source_revision, source)
            self.assertEqual(network.parent.column.policy, 2)
            terms = rewards.Terms.from_settings(settings, finality=settings[6, 'Finality'][0])
            self.assertEqual(network.parent.book.safety_terms, terms)
            book, _, _, contexts = start_block(network.parent, None)
            self.assertEqual(contexts[1].admission.author_pledge, money['AuthorPledge'])
            self.assertEqual(contexts[1].admission.maturity, terms.maturity)
            transactions.settle(book, (), network.parent.net, 1, policy=2)
            self.assertEqual(network.parent.supply, 0)
            self.assertEqual(network.parent.minimum, network.parent.model.size)
            objects = {row["type"]: bytes.fromhex(row["nbe"]) for row in network.trace["objects"]
                       if row["type"] != "FormatDefinition"}
            self.assertEqual(len(objects["Genesis"]), 274)
            self.assertEqual(len(objects["State"]), 131)
            self.assertEqual(objects["State"][2:34], Z)
            self.assertEqual(objects["Formats"][2], 16)
            self.assertTrue(all(objects["Formats"][4+i*35:6+i*35] == b"\x0a\x00" for i in range(16)))
            self.assertEqual(network.id, H("genesis", objects["Genesis"]))
            self.assertEqual(network.upgrade, H("upgrade-state", objects["UpgradeState"]))
            self.assertEqual(objects["UpgradeState"][2:34], network.rules)
            with self.assertRaisesRegex(ValueError, "source revision"):
                Network.founding(document+b"\n", definitions, table, profile, catalog=self.founding_catalog(profile),
                                 net=NET, time_ms=0, source_revision=source)
            for key, changed in ((parameters.OUTCOME_FLAG, (1, 0, 1, "flag")),
                                 ((6, "SampleDenominator"), (31, 32, 32, "units"))):
                mutated = settings.copy()
                mutated[key] = changed
                with self.assertRaises(ValueError):
                    parameters.decode(b"\x01\x00" + seq(parameters.encoded_rows(mutated)), founding=True)
            with self.assertRaises(ValueError):
                parameters.decode(b"\x01\x00" + seq(parameters.encoded_rows(settings)[1:]), founding=True)
        self.assertEqual(len(pins), 2)

    def test_body_and_hello_selectors(self):
        empty = SafetyBody()
        raw = empty.encode()
        self.assertEqual(raw, V8 + bytes(7))
        self.assertEqual(SafetyBody.decode(raw), empty)
        page = CoveragePage(Z, 0, 1, 0, 0)
        body = replace(empty, coverage=page)
        self.assertEqual(len(body.encode()), 73)
        self.assertEqual(SafetyBody.decode(body.encode()), body)
        with self.assertRaises(ValueError):
            replace(body, transition=Z).encode()
        with self.assertRaises(ValueError):
            SafetyBody.decode(V8 + bytes((0, 1)) + b"\x02\x00"*2 + bytes(8))
        hello = NET + Z + NONE + seq((b"\x1e", b"\x1f", b"\x20"))
        self.assertEqual(service.data_hello("nacre-data/8", V8+hello, NET, Z, policy=2), [30, 31, 32])
        with self.assertRaises(ValueError):
            service.data_hello("nacre-data/8", V7+hello, NET, Z, policy=2)
        with self.assertRaises(ValueError):
            service.private_session("nacre-infer/1")

    def test_measured_first_work(self):
        """The first header honors the committed InitialWork measured at founding (960000 at 1600/s),
        and the second takes the per-block rule over the observed first interval."""
        document = b"# Founding report\n"
        definitions = (b"# Definition\n",) * 16
        table = parameters.founding_table(money=parameters.FOUNDING_MONEY, initial_work=960000)
        settings = parameters.decode(table, founding=True)
        network = Network.founding(document, definitions, table, PRODUCTION, catalog=self.founding_catalog(PRODUCTION),
                                   net=u32(PRODUCTION.tag + 1) + u32(0), time_ms=1800000000000)
        parent = network.parent
        self.assertEqual(parent.book.settings[6, "InitialWork"][0], 960000)
        body = SafetyBody().encode()
        producer = bytes((17,)) * 32
        puzzle = puzzle_values(settings)
        # The production profile's work target is costly to mine in a unit test.
        with patch.object(SafetyHeader, "mine", lambda header, **_: header), patch.object(SafetyHeader, "check_work"):
            first = replay(network, parent, body, producer=producer,
                           time_ms=parent.times[-1] + 2 * puzzle["BlockMillis"]).child
            self.assertEqual(first.header.work, 960000)
            second = replay(network, first, body, producer=producer).child
        self.assertEqual(first.times[-1] - first.times[-2], 2 * puzzle["BlockMillis"])
        self.assertEqual(second.header.work, difficulty(first.times, first.header.work, puzzle))
        # The uncalibrated reference table starts from its own committed value.
        reference = Network.founding(document, definitions,
                                     parameters.founding_table(money=parameters.FOUNDING_MONEY), PRODUCTION,
                                     catalog=self.founding_catalog(PRODUCTION),
                                     net=u32(PRODUCTION.tag + 1) + u32(0), time_ms=1800000000000)
        self.assertNotEqual(reference.id, network.id)
        self.assertEqual(reference.parent.book.settings[6, "InitialWork"][0], 6000000)

    def test_first_work_and_archive(self):
        document = b"# Founding report\n"
        definitions = (b"# Definition\n",) * 16
        for profile in (TINY, PRODUCTION):
            network = Network.founding(document, definitions,
                                       parameters.founding_table(tiny=profile == TINY, money=parameters.FOUNDING_MONEY),
                                       profile, catalog=self.founding_catalog(profile),
                                       net=u32(profile.tag + 1) + u32(0),
                                       time_ms=1800000000000)
            parent = network.parent
            body = SafetyBody().encode()
            producer = bytes((17,)) * 32
            if profile == PRODUCTION:
                # The production profile's first work target is costly to mine in a unit test.
                with patch.object(SafetyHeader, "mine", lambda header, **_: header), patch.object(SafetyHeader, "check_work"):
                    result = replay(network, parent, body, producer=producer)
                self.assertEqual(len(work_hash(parent.id, result.child.header.encode())), 32)
            else:
                result = replay(network, parent, body, producer=producer)
            header = result.child.header
            self.assertEqual((len(header.encode()), header.package_bytes, result.charged), (591, 9, 600))
            self.assertEqual(header.part_root, header.__class__.part_root)
            self.assertEqual(result.block_pay, 100000)
            self.assertEqual(result.gross, 0)
            if profile == PRODUCTION:
                self.assertEqual(header.work, 6000000)
                continue
            checked = replay(network, parent, body, header=header.encode()).child
            self.assertEqual(checked.state, result.child.state)
            self.assertEqual(checked.release_index.latest.encode(), checked.model.release(checked.net, checked.id, 1))
            entry = ArchivedBlock(header.encode(), body)
            recovered = BranchIndex.recover(network, parent, [header.id], {header.id: entry}.get)
            self.assertEqual(recovered.tip.state, result.child.state)
            self.assertEqual(recovered.tip.release_index, result.child.release_index)

    def test_eleven_tests_new_tail(self):
        tokenizer, scoring = b"\x11" * 32, b"\x22" * 32
        target = safety.Target(NET, Z, 200, Z, 0, Z, Z, Z, Z, Z)
        probes = [safety.Probe(target, 1, True, Z, (i,), None) for i in range(12)]
        tests = [PermanentTest.derive(probe, tokenizer, scoring, fixture_text) for probe in probes]
        self.assertEqual(len({test.id for test in tests}), 12)
        seeded = PermanentTest.derive(replace(probes[0], seed=target.sample_base()), tokenizer, scoring, fixture_text)
        self.assertNotEqual(seeded.id, tests[0].id)
        self.assertTrue(seeded.wire.endswith(target.sample_base()))

        model = Model()
        other = SimpleNamespace(id=b"\x01" * 32)
        key = coverage_key(model.id, tokenizer, scoring)
        values = {}
        visited = []

        def evaluate(candidate, ordinal):
            visited.append((candidate.id, ordinal))
            return SimpleNamespace(U=0, S=0)

        for start in (0, 4):
            before = len(visited)
            page = check_coverage(values, 11, model, tokenizer, scoring, evaluate, start=start)
            self.assertEqual(visited[before:], [(model.id, i) for i in range(start, start+4)])
            merge_coverage(values, (page,))
        self.assertEqual(values[34, key], V1 + u64(8))
        visited.clear()
        landing = check_coverage(values, 11, model, tokenizer, scoring, evaluate)
        self.assertEqual(visited, [(model.id, i) for i in range(8, 11)])
        self.assertEqual(landing.through, 11)
        page = check_coverage(values, 12, model, tokenizer, scoring, evaluate, start=8)
        with self.assertRaisesRegex(ValueError, "incomplete landing"):
            check_coverage(values, 13, model, tokenizer, scoring, evaluate)
        visited.clear()
        landing = check_coverage(values, 12, model, tokenizer, scoring, evaluate)
        self.assertEqual(visited, [(model.id, i) for i in range(8, 12)])
        self.assertGreater(page.work, landing.work)
        merge_coverage(values, (page, landing))
        self.assertEqual(values[34, key], V1 + u64(12))
        with self.assertRaises(ValueError):
            check_coverage(values, 12, other, tokenizer, scoring, evaluate)
        self.assertTrue(check_coverage({}, 4, model, tokenizer, scoring, evaluate).passed)
        with self.assertRaisesRegex(ValueError, "page range"):
            check_coverage({}, 4, model, tokenizer, scoring, evaluate, start=0)
        with self.assertRaisesRegex(ValueError, "incomplete landing"):
            check_coverage({}, 5, model, tokenizer, scoring, evaluate)
        failed = check_coverage({}, 5, model, tokenizer, scoring, lambda _, i: SimpleNamespace(U=i == 3), start=0)
        with self.assertRaisesRegex(ValueError, "permanent test failed"):
            merge_coverage({}, (failed,))

    def test_coverage_router_slot_remap(self):
        parent = Model(TINY)
        blocks = list(TINY.configs)
        blocks[1] = replace(blocks[1], slots=blocks[1].slots[:-1] + ((12, True),))
        child = Model(TINY.reconfigure(blocks))
        page = CoveragePage(child.id, 0, len(child.manifest), 0, 0)
        restored, positions, raw = coverage_supplement(parent, page, child.manifest,
                                                       payload_cap=len(child.manifest), positions=9, raw=7776)
        self.assertEqual((restored.id, positions, raw), (child.id, 9, 7776))
        for pos, size in ((7, 7776), (9, 6144)):
            with self.assertRaisesRegex(ValueError, 'coverage replacement budget'):
                coverage_supplement(parent, page, child.manifest, payload_cap=len(child.manifest),
                                    positions=pos, raw=size)
        charge = check_coverage({}, 5, restored, Z, Z, lambda *_: SimpleNamespace(U=0),
                                start=0, positions=positions, raw=raw)
        baseline = check_coverage({}, 5, restored, Z, Z, lambda *_: SimpleNamespace(U=0), start=0, positions=7)
        self.assertEqual(charge.work - baseline.work, 2147483648)

    def test_coverage_checks_past_early_failure(self):
        model = Model(TINY)
        for count, start in ((4, None), (5, 0)):
            with self.subTest(start=start):
                visited = []

                def evaluate(_, ordinal):
                    visited.append(ordinal)
                    return SimpleNamespace(U=int(ordinal == 1))

                with patch.object(capacity, 'behavior_price', return_value=10):
                    check = check_coverage({}, count, model, Z, Z, evaluate, start=start)
                cold = capacity.layout_work(TINY).cold if start is not None else 0
                self.assertEqual((check.passed, check.through, check.work), (False, 4, cold + 40))
                self.assertEqual(visited, [0, 1, 2, 3])

                def unavailable(model, ordinal):
                    outcome = evaluate(model, ordinal)
                    if ordinal == 3:
                        raise Pending('missing permanent test')
                    return outcome

                visited.clear()
                with self.assertRaisesRegex(Pending, 'missing permanent test'):
                    check_coverage({}, count, model, Z, Z, unavailable, start=start)
                self.assertEqual(visited, [0, 1, 2, 3])

    def test_coverage_supplement_and_part_boundary(self):
        parent = Model()
        tensor = parent.profile.layout[0]
        a = b"\x00\x00\x80\x3f" + bytes(4 * tensor.length(0) - 4)
        b = b"\x00\x00\x00\x3f" + bytes(4 * tensor.length(1) - 4)
        child = Model(parent.profile, {(0, 0): a, (0, 1): b})
        chunks = [V1 + blob(raw) for _, raw in sorted(child.chunks.items())]
        payload = child.manifest + b"".join(chunks)
        page = CoveragePage(child.id, 0, len(child.manifest), 2, sum(map(len, chunks)))
        restored, positions, raw = coverage_supplement(parent, page, payload, payload_cap=len(payload),
                                                       positions=2, raw=4 * (len(a)+len(b)))
        self.assertEqual((restored.id, positions, raw), (child.id, 2, 2 * (len(a)+len(b))))
        for candidate, pos, size in ((child.manifest + b"".join(reversed(chunks)), 2, raw),
                                     (payload, 1, raw), (payload, 2, raw-1), (payload[:-1], 2, raw)):
            with self.assertRaises(ValueError):
                coverage_supplement(parent, page, candidate, payload_cap=len(payload), positions=pos, raw=size)
        release_info = replace(release(0), model=child.id)
        archive = {(17, child.id): child.manifest,
                   **{(16, digest): V1 + blob(chunk) for digest, chunk in child.chunks.items()}}
        self.assertEqual(recover_model(release_info, child.profile, archive.get).id, child.id)
        chunk_key = next(key for key in archive if key[0] == 16)
        for replacement in (None, b"invalid"):
            bad = archive | {chunk_key: replacement}
            with self.assertRaises(Pending):
                recover_model(release_info, child.profile, bad.get)
        for size in (1048576, 1048577):
            body = bytes(size - 1)
            count, digest = availability(body, None, {}, size, 1, coverage=CoveragePage(Z, 0, 1, 0, 0),
                                         supplement=b"x")
            from reference.py.nacre_ref.nbe import root

            wire = body + b"x"
            self.assertEqual((count, digest), (size, root(wire[i:i+1048576] for i in range(0, size, 1048576))))

    def test_neutral_repair_no_signal(self):
        before, after = SimpleNamespace(id=Z, size=32), SimpleNamespace(id=b"\x01" * 32, size=32)
        accepted = Accepted(V8, 0, 0, 0, after.id)
        stats = dict(D=0, guards_pass=True, se=500, quality_pass=False)
        terms = dict(repair_only=True, predicted=before.id, bounty=None, signals=0, episode=210)
        self.assertEqual(repair_minimum(before, after, 32, accepted, stats, **terms), 32)
        self.assertEqual(repair_minimum(before, SimpleNamespace(id=after.id, size=31), 32, accepted, stats, **terms), 31)
        for key, value in (("signals", 1), ("episode", None), ("predicted", after.id), ("repair_only", False)):
            with self.assertRaises(ValueError):
                repair_minimum(before, after, 32, accepted, stats, **(terms | {key: value}))
        with self.assertRaises(ValueError):
            repair_minimum(before, after, 32, accepted, stats | {"D": -1}, **terms)
        with self.assertRaises(ValueError):
            repair_minimum(before, before, 32, accepted, stats, **terms)

    def test_reorg_over_epoch_and_finding(self):
        common = advance(ReleaseIndex.genesis(release(0)), 2215)
        association = V1 + u64(2216) + bytes(64) + u64(200) + seq(()) * 2
        found = {(35, Z): V1 + u64(1) + u64(0) + option(u64(2216)), (36, bytes(64)): association}
        left = advance_releases(common, release(2216), {}, found)
        alternate = replace(release(2216), block=b"\x44" * 32)
        right = advance_releases(common, alternate, {}, {})
        self.assertEqual(left.predecessor(2216), release(199))
        self.assertEqual(right.predecessor(2216), alternate)
        self.assertEqual(common.predecessor(2215), release(2215))
        opening = next(rewards.history([12960]))[2]
        carried = rewards.issuance(12960, False, opening, 0, False)
        improved = rewards.issuance(12960, True, opening, 0, False)
        self.assertEqual(carried, (0, 0, False))
        self.assertEqual(improved[1], opening)
        self.assertEqual(rewards.issuance(12960, True, opening, 0, False), improved)

    def test_new_association_in_the_ledger_truncates_eligibility(self):
        """A new 36 at f targeting H removes every eligible height in [H, f)
        even though the ledger keeps permanent facts apart from live leaves;
        with an open episode f itself is not appended."""
        common = advance(ReleaseIndex.genesis(release(0)), 2215)
        before = Ledger({})
        after = before.copy()
        after._safety_write(36, bytes(64), V1 + u64(2216) + bytes(64) + u64(200) + seq(()) * 2)
        after._safety_write(35, Z, V1 + u64(1) + u64(0) + option(u64(2216)))
        self.assertNotIn((36, bytes(64)), after.values.live)
        index = advance_releases(common, release(2216), before.values, after.values)
        self.assertEqual(index.predecessor(2216), release(199))
        self.assertEqual(index.predecessor(250), release(199))
        self.assertEqual(advance_releases(common, release(2216), after.values, after.values).predecessor(250),
                         release(250))

    def test_crossing_intervals_and_old_fallback(self):
        first = advance(ReleaseIndex.genesis(release(0)), 2015)
        self.assertEqual(first.select(), Unavailable("review window", 2016))
        first = advance(first, 2016)
        self.assertEqual(first.select(), release(0))
        first = advance(first, 2215)
        clean = advance(first, 2216, cuts={2216: (200,)})
        self.assertEqual(advance(clean, 4232).select(), release(2216))
        opened = advance(first, 2216, cuts={2216: (200,)}, open_since=2216)
        fallback = advance(opened, 9000, open_since=2216)
        self.assertEqual(fallback.select(), release(199))
        self.assertEqual(fallback.select(4032), release(199))
        self.assertTrue(fallback.permits(release(199)))
        self.assertEqual(fallback.select(available=lambda _: False),
                         Unavailable("missing selected data", release=release(199)))
        self.assertEqual(fallback.select(latest=True), release(9000))

        cleared = advance(advance(opened, 2229, open_since=2216), 2230)
        self.assertEqual(advance(cleared, 4245).select(), release(199))
        self.assertEqual(advance(cleared, 4246).select(), release(2230))
        self.assertEqual(advance(cleared, 6262).select(4032), release(2230))
        before_first = advance(cleared, 2239)
        before_second = advance(before_first, 2249, cuts={2240: (210,)})
        after = advance(before_second, 2250, cuts={2250: (150,)})
        self.assertEqual(after.predecessor(2249), release(149))
        self.assertEqual(after.predecessor(2250), release(2250))
        self.assertEqual(before_second.predecessor(2239), release(199))
        self.assertEqual(before_second.predecessor(2249), release(2249))
        self.assertEqual(before_first.predecessor(2239), release(2239))

    def test_mixed_quote_anchor_plus_16(self):
        index = advance(ReleaseIndex.genesis(release(0)), 6000)
        anchor = ServiceAnchor(index)
        stable, recent = release(3984), release(5990)
        quote = tuple(sorted((stable, recent), key=Release.encode))
        self.assertEqual(index.select(), stable)
        self.assertEqual(market.band(anchor, stable), market.STABLE)
        self.assertEqual(market.band(anchor, recent), market.RECENT)
        self.assertEqual(market.quote_deadline(anchor, quote, stable), 6016)
        self.assertEqual(market.quote_deadline(anchor, quote, recent), 6006)
        self.assertEqual(market.band(anchor, release(1968)), market.STABLE)
        self.assertEqual(market.band(anchor, release(5985)), market.RECENT)
        self.assertEqual(market._cost((1000000, 1000000), 1, 1), 2)
        for height in (1967, 3985, 5984, 6001):
            with self.assertRaises(ValueError):
                market.band(anchor, release(height))
        with self.assertRaises(ValueError):
            market.quote_deadline(anchor, (release(3983),), stable)
        self.assertEqual(Release.decode(stable.encode()), stable)
        self.assertEqual(market.release_height(6001, 10), 6017)

    def test_signed_stable_service_and_reconciliation(self):
        model = Model()
        owner, reporter, stake, tab, peer = (u8(i) * 32 for i in range(1, 6))
        signer = TestKey(u8(6) * 32, u8(7) * 32)
        total_key = TestKey(u8(8) * 32, u8(9) * 32)
        book = Ledger()
        book.settings = parameters.founding_settings(tiny=True, money=parameters.FOUNDING_MONEY)
        book.credit(reporter, 10000000)
        book.credit(owner, 10000000)
        market.Stake(owner, 1, market.BOND+1, 10).save(book, stake, initial=True)
        market.Record(service.Provider(peer, b"", signer.public, stake), 0).save(book, owner, initial=True)
        market.Tab(reporter, owner, 1000000, 6100, total_key.public).save(book, tab, initial=True)

        def exact(height):
            return replace(release(height), model=model.id)

        index = ReleaseIndex.genesis(exact(0))
        for height in range(1, 6001):
            index = index.advance(exact(height))
        stable, recent = exact(3984), exact(5990)
        anchor = SimpleNamespace(net=NET, id=exact(6000).block, height=6000, release_index=index, book=book,
                                 model=model, service_score_budget=720000000000000)

        def ancestor(height):
            return anchor if height == 6000 else SimpleNamespace(net=NET, id=exact(height).block, height=height, model=model)

        anchor.ancestor = ancestor
        prices = u128(1000000) * 2
        releases = sorted((stable.encode(), recent.encode()))
        quote = V1 + NET + owner + u64(0) + peer + seq(releases) + prices + u32(32768) + u32(16) + u32(0) + u64(6000)
        quote_sig = signer.witness(NET, "provider-announce", quote)
        request = (V1 + NET + tab + u64(1) + owner + u64(0) + anchor.id + stable.encode()
                   + H("provider-quote", quote) + seq([u32(0)]) + option(None) + u32(1) + prices)
        authorization = market.FilingEnvelope(6000, 400000, 1, 10000000, 10000000)
        plan = market.preflight_purchase(anchor, quote, quote_sig, request, authorization, remaining=2)
        self.assertEqual((plan.filing_until, plan.redeem_before, plan.maximum_bill), (6016, 6244, 2))
        with self.assertRaisesRegex(ValueError, "remaining tab funds"):
            market.preflight_purchase(anchor, quote, quote_sig, request, authorization, remaining=1)
        with self.assertRaisesRegex(ValueError, "work capacity"):
            market.preflight_purchase(anchor, quote, quote_sig, request, authorization, remaining=2,
                                      remaining_work=plan.maximum_work-1)
        self.assertEqual(authorization.check(196608-6000, book.settings)[0], 196608)
        with self.assertRaisesRegex(ValueError, "filing capacity"):
            authorization.check(196609-6000, book.settings)

        def signed_output(token):
            output = seq([u32(token)]) + u8(1)
            receipt = (V1 + NET + owner + u64(0) + anchor.id + stable.encode() + tab + u64(1)
                       + H("infer-request", request) + H("infer-output", output) + u32(1) * 2 + prices + u128(2))
            return output, receipt, signer.witness(NET, "provider-response", receipt)

        output, receipt, signature = signed_output(0)
        writes = []
        journal = market.TabJournal(NET, tab).begin(plan, writes.append)
        journal = journal.complete(plan, output, receipt, signature, writes.append)
        total = V1 + NET + tab + u64(1) + u128(2)
        signed_total = total_key.witness(NET, "tab-total", total)
        journal = journal.acknowledge(plan, total, signed_total, writes.append)
        self.assertEqual(journal.total, 2)
        self.assertIs(journal.begin(plan, writes.append).complete(plan, output, receipt, signature, writes.append), journal)
        self.assertEqual(len(writes), 3)
        changed = replace(plan, request=replace(plan.request, wire=request + b"x"))
        self.assertTrue(journal.begin(changed, writes.append).paused)

        later = book.copy()
        market.exit_stake(later, stake, 6001)
        del later.tabs[tab]
        parent = SimpleNamespace(ids=tuple(exact(h).block for h in range(6016)), ancestor=ancestor)

        def dispute(token):
            out, core, sig = signed_output(token)
            r = Reader(core + blob(sig) + request + quote + blob(quote_sig) + out + u32(0))
            action = market.ProviderDispute.read(r)
            r.finish()
            return action

        work, _, conforms, good, _ = dispute(0).preflight(parent, later, reporter, 6016)
        self.assertEqual(work, plan.maximum_work)
        self.assertFalse(conforms())
        self.assertEqual(good[0].spendable(owner), later.spendable(owner) + market.ESCROW)
        _, _, mismatch, _, bad = dispute(1).preflight(parent, later, reporter, 6016)
        self.assertTrue(mismatch())
        self.assertEqual(bad[1], 50000000001)
        self.assertEqual(bad[0].providers[owner].frozen, 10048)
        self.assertEqual(next(iter(bad[0].dispute_due))[0], 6033)
        with self.assertRaises(ValueError):
            dispute(1).preflight(parent, bad[0], reporter, 6016)
        with self.assertRaises(ValueError):
            dispute(0).preflight(parent, later, reporter, 6017)

    def test_founding_terms_survive_successors(self):
        initial = parameters.founding_settings(tiny=True, money=parameters.FOUNDING_MONEY)
        upgrade.check_founding_successor(initial, initial)
        changed = initial | {(7, "ReviewBlocks"): (2017, 2017, 2017, "blocks")}
        with self.assertRaisesRegex(ValueError, "immutable"):
            upgrade.check_founding_successor(initial, changed)
        changed = initial | {(7, "FeeLimit"): (6339535, 6339535, 6339535, "units")}
        with self.assertRaisesRegex(ValueError, "filing capacity"):
            upgrade.check_founding_successor(initial, changed)

    def test_wait_boundaries(self):
        index = advance(ReleaseIndex.genesis(release(0)), 4032)
        self.assertEqual(index.select(), release(2016))
        self.assertEqual(index.select(4032), release(0))
        self.assertEqual(advance(index, 4033).select(4032), release(1))
        for wait in (2015, 4033, 2016.0):
            with self.assertRaises(ValueError):
                index.select(wait)

    def test_exact_landing_membership(self):
        digest = b"\x75" * 32
        header_id = release(200).block
        target = safety.Target(NET, release(0).block, 200, header_id, 1, digest, digest, digest, Z, digest)
        row = SafetyItem(2, 0, 0, 7, (0, []), (0, [])).encode()
        self.assertEqual(len(row), 39)
        result = H("exam-result", u16(4) + digest + Z + digest + row)
        leaves = [Z] * 4656
        leaves[1552] = result
        root, path = list_branch(leaves, 1552, len(leaves))
        fact = LandingFact(digest, Z, digest, TINY, TINY, digest, 7)
        header = SimpleNamespace(_version=V8, draw_rows=1552, item_count=4656, item_root=root,
                                 id=header_id, net=NET, genesis=target.genesis)
        accepted = u16(2) + u64(200) + u64(1) + Z + u64(1) + NONE
        origin = SimpleNamespace(id=header_id, column=SimpleNamespace(version=8), net=NET, rules=digest,
                                 header=header, landings=(None, fact, None),
                                 book=SimpleNamespace(values={(22, digest): accepted}))
        view = SimpleNamespace(height=200, ids=tuple(release(h).block for h in range(201)),
                               ancestor=lambda _: origin)
        proof = V1 + blob(row) + path
        self.assertEqual(authenticate_landing(view, target, proof).fact, fact)
        bid, item, bound_path, index, count = safety_item_location(u16(4) + header_id + row + path)
        self.assertEqual((bid, item.encode(), bound_path, index, count), (header_id, row, path, 1552, 4656))
        bad_path = list_branch(leaves, 1553, len(leaves))[1]
        for wrong in (V1 + blob(row) + bad_path, proof + Z):
            with self.assertRaises(ValueError):
                authenticate_landing(view, target, wrong)
        with self.assertRaises(ValueError):
            authenticate_landing(view, replace(target, after=Z), proof)
        pair = SimpleNamespace(draw=SimpleNamespace(id=digest), before=SimpleNamespace(id=Z),
                               after=SimpleNamespace(id=digest))
        table = SimpleNamespace(items=(item,) * len(leaves), pairs=(pair,) * 3, rows=1552, root=root,
                                _ids=lambda: iter(leaves))
        domain = NET + target.genesis
        with ComparisonProofs.open(header, table, local_reservations()) as archive:
            response = service.serve_sample(service.Find(1, 70, header_id, Z, 1552), domain, archive)
            self.assertEqual(response.wire, u16(4) + header_id + row + path)
            service.check_transport_object(response.inventory, response.wire, domain, policy=2, header=header)
            page = service.serve_sample(service.Find(2, 72, header_id, service.SINGLE_ROW, 1552), domain, archive)
            self.assertEqual(page.wire, u16(3) + header_id + digest + Z + digest + u64(1) + u64(0) + seq([response.wire]))

    def test_sampling_and_fallback_pins(self):
        sample = _draw_safety_sample(3, 5)
        self.assertTrue(_valid_safety_sample(sample, 3, 5))
        self.assertFalse(_valid_safety_sample(sample + sample, 3, 5))
        self.assertFalse(_valid_safety_sample(tuple(i + 5 * 1552 for i in sample), 3, 5))
        self.assertTrue(all(i % 1552 not in (1546, 1547) for i in sample))
        prefix = advance(ReleaseIndex.genesis(release(0)), 2215)
        opened = advance(prefix, 2216, cuts={2216: (200,)}, open_since=2216)
        anchors = [advance(opened, 8984, open_since=2216)]
        for h in range(8985, 9001):
            anchors.append(advance(anchors[-1], h, open_since=2216))
        contiguous, fallbacks = retain_service_releases(anchors)
        self.assertEqual((len(contiguous), fallbacks), (4049, {release(199)}))

    def test_full_checks_shared_endpoint_once(self):
        table = SafetyItemTable((), ())
        pair = SimpleNamespace(draw=object(), after=Model(), scorer_definition=None,
                               admitted_scorers=lambda _: nullcontext(("baseline", "child")))
        table.pairs = (pair, pair)
        item = SimpleNamespace(baseline=(0, ()), child=(0, ()), before_ids=(), after_ids=())
        table.items = (item,) * (2 * 1552)
        with patch.object(SafetyItemTable, "matches_endpoint", return_value=True) as calls:
            checked, evidence = table.check(Z, resources=local_reservations())
        self.assertEqual((len(checked), evidence), (3104, None))
        self.assertEqual(calls.call_count, 4656)

    def test_permanent_work_reserves(self):
        rules = capacity.CapacityRules(score_unit=1)
        unit = capacity.Capacity()
        args = (unit, unit, 100, 10, 80)
        base = capacity.coverage_limits(*args, 120, 0, 65536, rules=rules)
        enlarged = capacity.coverage_limits(*args, 400000000, 0, 65536, rules=rules)
        self.assertEqual((base.slots, base.block), (1, 1073742144))
        self.assertEqual((enlarged.slots, enlarged.block), (1, 1200000000))
        self.assertEqual(capacity.coverage_limits(*args, 120, 0, 1048576, rules=rules).slots, 0)
        charge = 300000000000000
        outcome = (capacity.PanelPrice(100, 10), capacity.Maxima(80, 120), charge + 1073742144)
        capacity.migration_coverage_budget(charge, charge, 32767, 32768, 100, 100, (outcome,))
        with self.assertRaises(ValueError):
            capacity.migration_coverage_budget(charge + 1, charge, 32767, 32768, 100, 100, (outcome,))
        capacity.migration_coverage_budget(charge, charge, 32768, 32768, 100, 100, (outcome,))
        with self.assertRaises(ValueError):
            capacity.migration_coverage_budget(charge, charge, 32769, 32768, 100, 100, (outcome,))
        layout = capacity.layout_work(PRODUCTION)
        a = capacity.behavior_price(layout)
        panel = sum(layout.panel().values()) + 8*a
        self.assertEqual(2*panel + 4*a + 4096*capacity.POSITION_WORK, 285706273789952)
