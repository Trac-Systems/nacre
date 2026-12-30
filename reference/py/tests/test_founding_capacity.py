"""Founding scoring work on production layouts and comparison rows."""
from dataclasses import replace
from functools import reduce
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from reference.py.nacre_ref import admission, capacity, replay, upgrade
from reference.py.nacre_ref.consensus import Accepted, Improvement, NET, SafetyBody, SafetyHeader, Transition
from reference.py.nacre_ref.edits import RELEASE, WIDEN, Capacity as EditCapacity, Change, Edit, Op
from reference.py.nacre_ref.ledger import Ledger
from reference.py.nacre_ref.model import EMBED, HEAD, NORM, PRODUCTION, Model, Region
from reference.py.nacre_ref.nbe import H, MAX_U128, V1, V2, Z, Reader, root, u8, u64
from reference.py.nacre_ref.network import BlockColumn, capacity_rules
from reference.py.nacre_ref.node_stream import Reservations, Resources
from reference.py.nacre_ref.parameters import FOUNDING_MONEY, founding_settings
from reference.py.nacre_ref.proofs import bind_safety_item
from reference.py.nacre_ref.staging import changes
from reference.py.nacre_ref.verification import Comparison
from reference.py.tests.test_capacity import with_words
from reference.py.tests.test_edits import RECIPE
from reference.py.tests.test_safety_panel import ALL_SAFE, items
from reference.py.tests.test_text_pool import text_catalog, text_draw


def widen(width, layer=0, profile=PRODUCTION):
    return Change(WIDEN, layer, width).transform(profile)


def quote(profile):
    layout = capacity.layout_work(profile)
    return capacity.PanelPrice.of(layout, founding=True), layout.service(32767)


def parent(model, live=capacity.Capacity()):
    settings = founding_settings(money=FOUNDING_MONEY)
    catalog = text_catalog()
    book = Ledger(exams=SimpleNamespace(base=catalog, pending={}))
    book.settings = settings
    book.parameters = b"\x01" * 32
    rules = b"\x02" * 32
    return SimpleNamespace(model=model, maxima=capacity.HistoricalMaxima.genesis(model), book=book, height=0,
                           controller=capacity.Controller(capacity=live, rules=capacity_rules(settings)),
                           id=b"\x03" * 32, net=NET, rules=rules, minimum=model.size, base=1000, target=17180,
                           column=BlockColumn.from_rules(settings, rules, book.parameters, catalog))


def proposal(p, candidate):
    caps = upgrade.Caps(work=MAX_U128, positions=MAX_U128, raw=MAX_U128, payload=MAX_U128)
    return upgrade.FoundingProposal(b"\x04" * 32, p.rules, p.book.exams.base.id, b"\x05" * 32,
                                    p.book.parameters, p.book.settings, {}, p.book.exams.base, caps, candidate, {})


def accepted(draw, claims):
    return Improvement(Z, 1, 0, 3, Z, draw.seed, draw.pool, draw.id, (), Z, tuple(claims))


class FoundingCapacity(TestCase):
    def test_release_then_widen_at_reduced_capacity(self):
        draw = text_draw()
        registered = capacity.Capacity(score=2)
        live = capacity.Capacity(score=1)
        anchor = parent(Model(PRODUCTION), registered)
        release = tuple(Change(RELEASE, None, slot) for slot in range(31, 7, -1))
        grow = Change(WIDEN, 0, 565248)
        released = reduce(lambda profile, change: change.transform(profile), release, PRODUCTION)
        widened, prefix = grow.transform(PRODUCTION), grow.transform(released)
        edits = (Edit(4, (Op(0, Region(released.ordinals[NORM], ((0, 1),)), (0x3f800000,)),),
                      RECIPE, changes=release, version=V2),
                 Edit(0, (Op(0, Region(widened.ordinals[HEAD], ((0, 1), (0, 1))), (0x3f800000,)),),
                      RECIPE, changes=(grow,), version=V2))
        terms = SimpleNamespace(policy=2, capacity=registered, admission=admission.AdmissionRules(),
                                trial=SimpleNamespace(a=1, b=18, anchor_height=0))
        service = anchor.maxima.service.price
        x, job = quote(widened)
        self.assertEqual(x.forward(service, job), 1_440_313_854_433_184)
        x, job = quote(prefix)
        self.assertEqual(x.forward(service, job), 1_439_385_381_582_752)
        cut_check = replay.growing_prefix_check(anchor, live, replay.prices(anchor, live), terms)
        with self.assertRaisesRegex(ValueError, "forward work"):
            cut_check(widened)

        h = terms.trial.b
        model = anchor.model
        payloads, openings, entries, claims = {}, [], [], []
        pledge = anchor.book.parameter(7, "AuthorPledge")
        for i, edit in enumerate(edits, 1):
            wire = edit.declaration(anchor.height)
            declaration = admission.Declaration.read(Reader(wire), capacity.edit_limits(registered))
            locks, _ = replay.declaration_preflight(declaration, anchor, anchor, registered, terms=terms)
            model, _ = edit.apply(model, anchor.height, wire, anchor=anchor.model.profile,
                                  prior=tuple(entry.locks for entry in entries), capacity=EditCapacity(*registered))
            digest = bytes((i,)) * 32
            author = bytes((i + 2,)) * 32
            commit = SimpleNamespace(id=digest, core_id=digest, policy=2, net=NET, anchor=anchor.id, start=1,
                                     trial=0, declared=declaration, author=author, expected=None, repair_only=False)
            entries.append(admission.Registered(commit, i, h, locks))
            payload = edit.payload()
            payload_id = H("edit-payload", payload)
            payloads[payload_id] = payload
            openings.append(SimpleNamespace(commit=digest, payload=payload_id, length=len(payload), signals=0))
            claims.append(Accepted(b"", 1, 0, 1, model.id))
            anchor.book.values[29, digest] = V1 + author + u64(h) + pledge.to_bytes(16, "little") + b"\0"
            subject = H("state-key", u8(29) + digest)
            anchor.book.values[21, u64(h + 1) + u8(29) + subject] = V1 + u8(6) + pledge.to_bytes(16, "little") + author
        p = SimpleNamespace(**vars(anchor))
        p.height = h - 1
        p.controller = replace(anchor.controller, capacity=live)
        p.registrations, p.last_structure = entries, 0
        p.ancestor = lambda height: anchor if height == 0 else SimpleNamespace(edit_locks=())
        improvement = replace(accepted(draw, claims), registration_root=root(entry.commit.id for entry in entries))
        with (patch.object(replay, "check_landing_draw", return_value=draw),
              patch.object(admission.Reveal, "decode", side_effect=openings),
              patch.object(admission, "check_opening")):
            resources = Reservations(lambda: Resources(memory=1 << 35), ".")
            result = replay.regular(p, p.book, improvement, payloads, terms, resources=resources)
        self.assertEqual(result.model.profile, prefix)
        self.assertEqual(result.usage.positions, 13542)

    def test_recovery_prices_the_founding_reserve(self):
        model = with_words(Model(widen(98304)), HEAD, (((1, 0), 0x3f800000),))
        model = with_words(model, NORM, (((0,), 0x3f800000),))
        model = with_words(model, EMBED, (((0, 0), 0x3f800000),))
        p = parent(model)
        terms = replay.delivery_terms(p)
        self.assertEqual(terms.coefficients, 2)
        self.assertEqual(capacity.keep(capacity.PanelPrice(terms.panel, terms.test), terms.service) + terms.panel,
                         725_741_658_112_928)
        self.assertEqual(terms.terms(capacity.Capacity(), p.controller.rules), (True, (8_744_960, 0)))
        self.assertEqual(terms.terms(capacity.Capacity(score=1), p.controller.rules), (False, (720_000_000_000_000, 1)))
        self.assertEqual(capacity.Delivery(score=4_372_480).points(terms, capacity.Capacity())[0], capacity.POINT // 2)

    def test_actual_text_panels_at_activation_and_landing(self):
        launch = parent(Model(PRODUCTION))
        candidate = with_words(launch.model, HEAD, (((0, 0), 0x3f800000),))
        checked = proposal(launch, candidate)
        before = parent(Model(widen(139264)), capacity.Capacity(score=1))
        transition = Transition(checked.proposal_id, candidate.id, 1, before.rules, before.model.id, before.minimum)
        pair = replay.Activation(transition, candidate).comparisons(before, NET)
        positions, raw = changes(before.model, candidate)
        self.assertEqual(positions, 3266)
        panels = replay.panel_prices(pair)
        self.assertEqual(capacity.work_charge(panels, positions)[0], 230_919_201_626_112)
        launch_price, _ = quote(PRODUCTION)
        self.assertEqual(capacity.work_charge((launch_price.panel,) * 2, 1,
                                              (launch_price.tests(capacity.TEST_RESERVE),))[1], 281_309_301_020_672)
        activation = replay.preflight_activation(before, transition, checked)
        self.assertEqual((activation.candidate, activation.positions, activation.raw), (candidate, positions, raw))

        profile = widen(1552, 1, before.model.profile)
        after = with_words(Model(profile), HEAD, (((0, 0), 0x3f800000),))
        positions, _ = changes(before.model, after)
        self.assertEqual(positions, 41)
        panels = replay.panel_prices((Comparison(1, text_draw(), before.model, after),))
        work, _ = capacity.work_charge(panels, positions)
        self.assertEqual(work, 299_304_219_199_488)
        admission.check_regular_one_unit(admission.Usage(positions=positions), work, True, 300_000_000_000_000)

    def test_text_rows_reach_keyless_framing(self):
        p = parent(Model(PRODUCTION))
        draw = text_draw(migration=True)
        rows = tuple(replay.SafetyItem(**vars(item)) for item in items(ALL_SAFE, number=0, draw=draw))
        pair = Comparison(0, draw, p.model, p.model)
        body = SafetyBody(transition=Z, items=rows, draw_rows=draw.rows)
        r = Reader(rows[1000].encode())
        item = replay.SafetyItem.read(r, 0, 1000, rows=draw.rows)
        r.finish()
        self.assertEqual((item.kind, item.ordinal), (26, 0))
        with self.assertRaisesRegex(ValueError, "safety item location"):
            replay.SafetyItem.read(Reader(rows[1000].encode()), 0, 1000)
        data = body.encode()
        empty = root(())
        table = replay.SafetyItemTable((pair,), rows)
        header = SafetyHeader(NET, p.id, 1, p.id, 1, 1, Z, *p.column.commitments, p.model.id, Z, 0,
                              empty, empty, empty, 1008, table.root, 0, 17180, 0, H("block-body", data), 0,
                              len(data), draw_rows=1008)
        p.ids = (p.id,)
        p.net_at = lambda _: NET
        header, _ = replay.selected_header(p, header.encode(), None)
        decoded = SafetyBody.decode(data, migration=True, header=header, rows=draw.rows,
                                    read_item=replay.SafetyItem.read)
        self.assertEqual(decoded.items, rows)
        self.assertEqual(table.statistics(p.book.settings)[0]["before"]["B"], 0)
        self.assertEqual(bind_safety_item(table.dispute(header.id, 1000), header, table), (1000, pair, item))
        improvement = accepted(draw, (Accepted(b"", 1, 0, 1, p.model.id),))
        terms = SimpleNamespace(policy=2, admission=admission.AdmissionRules())
        entry = SimpleNamespace(commit=SimpleNamespace(encode=lambda _: b""))
        row_bytes = sum(len(item.encode()) for item in rows)
        for size in (row_bytes, 43_424):
            self.assertTrue(replay.one_unit_framing(improvement, terms, entry, size, p.controller.rules, rows=1008))
        for size in (39_391, 43_425):
            self.assertFalse(replay.one_unit_framing(improvement, terms, entry, size, p.controller.rules, rows=1008))

    def test_exact_migration_position_endpoint(self):
        launch = parent(Model(PRODUCTION))
        candidate = with_words(launch.model, "layers.0.mlp.gate_proj.weight", (((0, 0), 0x3f800000),))
        profile = widen(42240, None, widen(4096))
        p = parent(Model(profile), capacity.Capacity(positions=1))
        checked = proposal(launch, candidate)
        transition = Transition(checked.proposal_id, candidate.id, 1, p.rules, p.model.id, p.minimum)
        positions, raw = changes(p.model, candidate)
        self.assertEqual((positions, raw), (32768, 8_702_656_512))
        pair = replay.Activation(transition, candidate).comparisons(p, NET)
        work, _ = capacity.work_charge(replay.panel_prices(pair), positions)
        self.assertEqual(work, 226_750_724_708_352)
        price, service = quote(profile)
        self.assertEqual(work + price.forward(service, service), 633_563_706_601_376)
        self.assertEqual(replay.preflight_activation(p, transition, checked).positions, 32768)
        self.assertEqual(capacity.edit_limits(p.controller.capacity).positions, 65536)
        p.controller = replace(p.controller, capacity=capacity.Capacity())
        self.assertIsNone(replay.preflight_activation(p, transition, checked).candidate)
