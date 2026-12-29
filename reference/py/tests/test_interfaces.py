"""Current interface parity and authenticated format vectors."""
import base64
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path
import re
from unittest import TestCase

from reference.py.tests.interface_inventory import (
    ALIASES,
    CONTROLS,
    LOCAL_ENTRIES,
    OPERATIONS,
    SCHEMAS,
    Field,
    assert_binding_parity,
    binding_entries,
)

EMPTY_JOB_DIGEST = "969b3862953a44550f6f51ecf122654620e1d4fe7b3431b4ffc8914702b55a36"
# H("api-object", rows) over the operator plan and outcome rows below.
OPERATOR_DIGEST = "0398bbed5e756df48dc1a4bc00cd6847761b37f1e5771fbe9d017f4b771b0f29"


class InterfaceInventory(TestCase):
    def test_manifest(self):
        # Check that operation names are unique and that each role follows the
        # rules in spec 13, Operation manifest.
        self.assertEqual(len({row.name for row in OPERATIONS}), len(OPERATIONS))
        roles = Counter(row.role for row in OPERATIONS)
        self.assertEqual(set(roles), {"R", "L", "S", "T", "P", "H"})
        tagged = [row for row in OPERATIONS if row.action_tag is not None]
        self.assertEqual([row.action_tag for row in tagged], [*range(44), *range(50, 54), *range(55, 60)])
        self.assertEqual([(row.action_tag, row.role, row.name) for row in tagged[-5:]],
                         [(55, "H", "chain/dispute"), (56, "H", "exam/post"), (57, "H", "exam/open"),
                          (58, "H", "safety/commit"), (59, "H", "safety/open")])
        self.assertEqual([row.action_tag for row in tagged if Field("disclose", "true", True) in row.fields],
                         [53, 56, 57, 59])
        self.assertEqual({row.name for row in OPERATIONS if row.money_sensitive},
                         {row.name for row in OPERATIONS if row.role in "STPH"}
                         - {"upgrade/reject", "node/finality-recover", "safety/preview", "safety/prepare"})
        self.assertEqual(sum(row.human_guarded for row in OPERATIONS), roles["H"])
        by_name = {row.name: row for row in OPERATIONS}
        status = by_name["exam/post-status"]
        self.assertEqual((status.role, status.fields, status.result),
                         ("R", (Field("id", "H", True),), "ExamPostStatus"))
        self.assertEqual(by_name["wallet/actions"].fields,
                         (Field("submit", "Submit", True), Field("actions", "[Wire<Action>,64]", True),
                          Field("disclose", "true", False)))
        self.assertEqual(by_name["wallet/actions"].disclosure_tags, (53, 56, 57, 58, 59))
        submit = by_name["wallet/submit"]
        self.assertTrue(submit.human_guarded)
        # Both signed submission and sponsor signing accept optional disclosure confirmation.
        self.assertEqual(submit.fields, (Field("signed", "Ref<SignedTx>", True), Field("disclose", "true", False)))
        self.assertEqual(submit.disclosure_tags, (53, 56, 57, 58, 59))
        self.assertEqual(by_name["wallet/sponsor-sign"].disclosure_tags, (53, 56, 57, 58, 59))
        self.assertEqual(by_name["wallet/relay-signed"].role, "S")
        # Spec 13 §2.1: without the optional sender proof the node signs
        # with the approved session key.
        for name in ("bounty/open", "bounty/reveal", "bounty/settle"):
            self.assertEqual(by_name[name].role, "S")
            self.assertEqual(by_name[name].fields,
                             (Field("submit", "Submit", True), Field("action", "Wire<Action>", True),
                              Field("sender_proof", "Wire<Proof>", False)))
        self.assertEqual(by_name["jobs/page"].role, "R")
        for row in OPERATIONS:
            with self.subTest(operation=row.name):
                self.assertEqual(len(row.fields), len({field.name for field in row.fields}))

    def test_job_and_page_schemas(self):
        jobs = {row.name: row for row in OPERATIONS if row.job_result}
        self.assertEqual(len(jobs), 29)
        self.assertTrue(all(row.result == "Job" for row in jobs.values()))
        stored_collections = {name: row.job_result for name, row in jobs.items()
                              if row.job_result.startswith("Page<")}
        self.assertEqual(stored_collections, {
            "model/diff": "Page<Entry>",
            "model/slices-preview": "Page<Metric>",
            "work/probes": "Page<Metric>",
            "work/agent-start": "Page<Entry>",
            "compute/benchmark": "Page<Metric>",
            "work/check-trial": "Page<Metric>",
        })
        page_fields = (Field("limit", "U", False), Field("cursor", "Text", False))
        for row in OPERATIONS:
            with self.subTest(operation=row.name):
                if row.name == "jobs/page":
                    self.assertEqual(row.fields, (Field("job_id", "H", True), page_fields[1]))
                elif row.name in stored_collections:
                    self.assertEqual(row.fields[-1:], page_fields[:1])
                    self.assertNotIn("cursor", {field.name for field in row.fields})
                elif row.result.startswith("Page<"):
                    self.assertEqual(row.fields[-2:], page_fields)
                else:
                    self.assertTrue({"limit", "cursor"}.isdisjoint(field.name for field in row.fields))
        self.assertEqual(jobs["model/diff"].fields[2].cli_flag, "--common-panel")
        self.assertEqual(jobs["jobs/import"].job_result, "Artifact")

    def test_binding_spellings_and_exceptions(self):
        self.assertEqual(len(ALIASES), 6)
        self.assertEqual(len(CONTROLS), 4)
        operation_names = {row.name for row in OPERATIONS}
        self.assertTrue(all(alias.operation in operation_names for alias in ALIASES))
        self.assertEqual([(row.mcp_name, row.mcp_result) for row in LOCAL_ENTRIES if row.mcp_name],
                         [("nacre_node_start", "Job")])
        start = next(row for row in LOCAL_ENTRIES if row.cli_name == "nacre node start")
        self.assertIn(Field("home_router", "B", False), start.fields)
        self.assertIn("--home-router", [field.cli_flag for field in start.fields])
        self.assertEqual([(row.cli_name, row.mcp_operation) for row in LOCAL_ENTRIES if row.mcp_operation],
                         [("nacre agent", "work/agent-start")])
        local = {row.cli_name: row for row in LOCAL_ENTRIES}
        self.assertEqual(local["nacre exam prepare"].fields, (Field("candidate", "H", True),))
        self.assertEqual(local["nacre exam open-seal"].fields,
                         (Field("seal", "H", True), Field("submit", "Submit", True),
                          Field("disclose", "true", True)))
        sign = local["nacre wallet sign"]
        self.assertEqual(sign.fields, (Field("tx", "Ref<Tx>", True), Field("disclose", "true", False)))
        self.assertEqual(sign.disclosure_tags, (53, 56, 57, 58, 59))

        launchers = sum(row.mcp_name is not None for row in LOCAL_ENTRIES)
        for binding, count, relay in (
            ("http", len(OPERATIONS) + len(CONTROLS), "/v1/wallet/relay-signed"),
            ("cli", len(OPERATIONS) + len(ALIASES) + len(LOCAL_ENTRIES), "nacre wallet relay-signed"),
            ("mcp", len(OPERATIONS) + launchers, "nacre_wallet_relay_signed"),
        ):
            with self.subTest(binding=binding):
                entries = list(binding_entries(binding))
                assert_binding_parity(binding, entries)
                self.assertEqual(len(entries), count)
                self.assertEqual(dict(entries)[relay].name, "wallet/relay-signed")

    def test_parity_rejects_missing_tag_56(self):
        entries = [(name, row) for name, row in binding_entries("http") if name != "/v1/exam/post"]
        with self.assertRaisesRegex(AssertionError, r"missing=\['/v1/exam/post'\]"):
            assert_binding_parity("http", entries)

        entries = [(name, replace(row, action_tag=None) if name == "/v1/exam/post" else row)
                   for name, row in binding_entries("http")]
        with self.assertRaisesRegex(AssertionError, r"changed=\['/v1/exam/post'\]"):
            assert_binding_parity("http", entries)

    def test_parity_rejects_renamed_method(self):
        entries = [("nacre_exam_publish", replace(row, name="exam/publish")) if name == "nacre_exam_post"
                   else (name, row) for name, row in binding_entries("mcp")]
        with self.assertRaisesRegex(AssertionError, "missing=.*nacre_exam_post.*unexpected=.*nacre_exam_publish"):
            assert_binding_parity("mcp", entries)

    def test_parity_rejects_colliding_spellings(self):
        for binding, old, collision in (
            ("http", "/v1/node/status", "/v1/auth/attach"),
            ("cli", "nacre wallet lock", "nacre wallet time-lock"),
            ("mcp", "nacre_node_start_info", "nacre_node_start"),
        ):
            with self.subTest(binding=binding):
                entries = [(collision if name == old else name, row) for name, row in binding_entries(binding)]
                with self.assertRaisesRegex(AssertionError, f"duplicate spelling: {collision}"):
                    assert_binding_parity(binding, entries)


class InterfaceVectors(TestCase):
    def test_authenticated_catalog(self):
        from reference.py.nacre_ref.nbe import Reader
        from reference.py.nacre_ref.parameters import document
        from reference.py.tests.checkpoints import network

        trace = network().trace
        formats_row = next(row for row in trace["objects"] if row["type"] == "Formats")
        formats = Reader(bytes.fromhex(formats_row["nbe"]))
        formats.version()
        self.assertEqual(formats.varint(), 16)
        formats.take(13 * 35)
        self.assertEqual((formats.uint(1), formats.uint(2)), (13, 8))
        ref = formats.take(32).hex()
        definition = next(row for row in trace["objects"]
                          if row["id"] == ref and row["type"] == "FormatDefinition")
        raw = bytes.fromhex(definition["nbe"])
        self.assertEqual(raw, document(13))
        self.assertIn(EMPTY_JOB_DIGEST.encode(), raw)

    def test_empty_job_result(self):
        from reference.py.nacre_ref.nbe import H, string, u32

        page = json.dumps(dict(items=[], next_cursor=None), separators=(",", ":")).encode()
        stream = u32(len(page)) + page
        self.assertEqual(stream, b'\x1f\x00\x00\x00{"items":[],"next_cursor":null}')
        self.assertEqual(len(stream), 35)
        digest = H("api-object", string("Page<Metric>") + stream)
        self.assertEqual(digest.hex(), EMPTY_JOB_DIGEST)
        self.assertNotEqual(digest, H("api-object", string("Page<Entry>") + stream))
        self.assertNotEqual(digest, H("api-object", string("Page<Metric>") + page))


# The exam/plan operation, ExamPlan, N item positions and the human-only compact
# filing (13:52–70,300–335,445–480,680–692), independent of the Rust node.
SPEC = Path(__file__).resolve().parents[3] / "spec" / "13-interfaces.md"
STORED_ROWS = 1544
U64 = 2**64 - 1


def _spec_text():
    return SPEC.read_text(encoding="utf-8")


def _spec_shape(name):
    """The §1.1 expression for `name`, joined across continuation lines."""
    text = _spec_text()
    start = text.index(f"\n{name} = ") + len(name) + 4
    depth = 0
    for end, char in enumerate(text[start:], start):
        depth += char == "{"
        depth -= char == "}"
        if depth == 0:
            return "".join(text[start:end + 1].split())
    raise AssertionError(name)


def _split_fields(declaration):
    fields, depth, current = [], 0, ""
    for char in declaration:
        if char == "," and depth == 0:
            fields.append(current)
            current = ""
            continue
        depth += char in "{[<"
        depth -= char in "}]>"
        current += char
    return [field for field in (*fields, current) if field]


def _spec_operation(name):
    match = re.search(rf"^([RLSTPH]) {re.escape(name)}\((.*?)\) → (.+)$", _spec_text(), re.M)
    role, declaration, result = match.groups()
    return role, tuple(Field(field.split(":", 1)[0].removesuffix("?"), field.split(":", 1)[1],
                             not field.split(":", 1)[0].endswith("?"))
                       for field in _split_fields(declaration)), result


class PlanError(Exception):
    pass


def reference_exam_plan(source, start, terms):
    """exam/plan on the checked source, as a 13 JSON-ready record."""
    if start == 0 or start - 1 > source["height"] or source["transition"] == start:
        raise PlanError("not-found")
    if start - 1 > source["verified"]:
        raise PlanError("unverified")
    if terms is None or source["anchor"] is None:
        raise PlanError("missing-data")
    if (terms["net"] != source["net"] or terms["anchor"] != source["anchor"]
            or terms["start"] != start or terms.get("released_for", start) != start):
        raise PlanError("wrong-branch")
    heights = terms["heights"]
    transition = source["transition"]
    cancelled = transition is not None and start < transition <= heights["last"]
    released = heights["buried"] <= min(source["height"], source["verified"]) and not cancelled
    plan = terms.get("plan")
    if plan is None:
        enabled, wire, rows = False, None, STORED_ROWS
    else:
        registry, plan = plan
        enabled = True
        wire = base64.urlsafe_b64encode(plan.encode(registry)).rstrip(b"=").decode()
        rows = plan.schedule(registry).rows
    draw = terms.get("draw") if released else None
    record = dict(
        at=dict(network=source["net"][0], fork=source["net"][1], height=str(source["height"]),
                block_id=source["block"]),
        deadline=dict(anchor=terms["anchor"], start=str(start), trial=str(terms["trial"]),
                      seal=str(heights["seal"]), draw_height=str(heights["draw_height"]),
                      first=str(heights["first"]), last=str(heights["last"])),
        rules=terms["rules"], pool=terms["pool"], enabled=enabled, plan=wire, rows=str(rows), draw=draw,
    )
    return record, cancelled


def _block(height):
    return (height.to_bytes(8, "little") + b"\xb0" * 24).hex()


HEIGHTS = dict(seal=745, draw_height=748, buried=750, first=751, last=761)
NET = (int.from_bytes(b"NT1\0", "little"), 0)


def _source(height, verified, start, transition=None):
    return dict(net=NET, height=height, block=_block(height), verified=verified,
                anchor=_block(start - 1) if start else None, transition=transition)


def _terms(**changes):
    terms = dict(net=NET, anchor=_block(743), start=744, trial=3, heights=HEIGHTS,
                 rules="11" * 32, pool="22" * 32)
    terms.update(changes)
    return terms


def _roster(enabled):
    from reference.py.nacre_ref.outcome import Family, Registry

    return Registry(tuple(Family(i, class_=int(i == 3), enabled=enabled(i)) for i in range(32)))


def reference_plan_framing(raw):
    """Roster-free 05 Plan 2 framing: version, scale, count 32..87354, levels."""
    from reference.py.nacre_ref.nbe import Reader
    from reference.py.nacre_ref.outcome import MAX_FAMILIES, MAX_SCALE

    if len(raw) > 6 + 3 + MAX_FAMILIES:
        return "too-large"
    try:
        r = Reader(raw)
        if r.uint(2) != 2:
            return "invalid-argument"
        scale = r.uint(4)
        count = r.varint()
        levels = r.take(count) if 32 <= count <= MAX_FAMILIES else None
        r.finish()
    except ValueError:
        return "invalid-argument"
    if levels is None or (scale and (scale & (scale - 1) or scale > MAX_SCALE)) or max(levels) > 7:
        return "invalid-argument"
    return "ok"


def reference_action_55(raw):
    """Action 55 framing: compact Filing 1 under policy 1, else ItemDispute 2."""
    if raw[:1] != b"\x37":
        return "invalid-argument"
    body = raw[1:]
    if body[:2] != b"\x01\x00":
        return "legacy"
    if len(body) < 85 or body[66:68] != b"\x01\x00":
        return "invalid-argument"
    siblings = body[84]
    if siblings >= 0x80:
        return "invalid-argument"
    if siblings > 64:
        return "too-large"
    return "ok" if len(body) == 85 + 32 * siblings else "invalid-argument"


def reference_index(rows, comparisons, comparison, position, m=0):
    """06 flat leaf index R×((comparison+m)−1)+position, checked in u64."""
    count = rows * comparisons
    if count > U64:
        raise OverflowError("item count")
    pair = comparison + m - 1
    if not 0 <= pair < comparisons or not 0 <= position < rows:
        raise ValueError("comparison row position")
    index = rows * pair + position
    assert index < count
    return index


def _compact(siblings):
    return (b"\x37\x01\x00" + b"\xb1" * 32 + b"\xe5" * 32 + b"\x01\x00" + (7).to_bytes(8, "little")
            + (2104).to_bytes(8, "little") + bytes([siblings]) + b"\x51" * (32 * siblings))


PLAN_FIELDS = (("plan/anchor", "height"), ("plan/start", "height"), ("plan/scale", "scale"),
               ("plan/rows", "rows"), ("plan/families", "families"), ("plan/enabled", "families"),
               ("plan/next_update", "height"))
FAMILY_FIELDS = (("enabled", "flag"), ("generator", "version"), ("class", "class"),
                 ("weight_numerator", "weight"), ("weight_denominator", "weight"), ("level", "level"),
                 ("factor", "factor"), ("rows", "rows"), ("quota", "jobs"), ("input_ids", "ids"),
                 ("generation_ids", "ids"))
BAND_FIELDS = (("factor", "factor"), ("quota", "jobs"), ("first", "position"), ("input_ids", "ids"),
               ("generation_ids", "ids"))
OUTCOME_FIELDS = (("outcome/before", "ticks"), ("outcome/after", "ticks"), ("outcome/gain", "ticks"),
                  ("outcome/standard_error", "ticks"), ("outcome/variance", "ticks2"),
                  ("outcome/guards_pass", "flag"))
BAND_OUTCOME_FIELDS = (("wins", "jobs"), ("losses", "jobs"), ("both_pass", "jobs"), ("both_fail", "jobs"),
                       ("variance", "ticks2"), ("veto", "flag"))
SETTLED_FIELDS = (("outcome/credit", "ticks"), ("outcome/credited_gain", "ticks"),
                  ("outcome/demand", "ticks"), ("outcome/payment", "base"))


def next_update(height):
    return (max(height - 24, 0) // 144 + 1) * 144 + 24


def reference_plan_fields(registry, plan, start):
    """The exam plan operator view: header, then families in registry order."""
    from reference.py.nacre_ref.outcome import FACTORS

    schedule = plan.schedule(registry)
    header = (start - 1, start, plan.scale, schedule.rows, len(registry.families),
              len(registry.enabled), next_update(start - 1))
    rows = [(name, value, unit) for (name, unit), value in zip(PLAN_FIELDS, header)]
    for family, level in zip(registry.families, plan.levels):
        bands = [band for band in schedule.bands if band.family.id == family.id]
        weight = registry.weight(family.id)
        factor = FACTORS[level]
        quota = sum(band.quota for band in bands)
        values = (int(family.enabled), family.generator, family.class_, weight.numerator,
                  weight.denominator, level, factor, quota, quota,
                  (8192 if family.class_ == 1 else 512) * factor, 128 * factor)
        rows += [(f"family/{family.id}/{name}", value, unit) for (name, unit), value in zip(FAMILY_FIELDS, values)]
        for band in bands:
            values = (band.factor, band.quota, band.first, band.input_ids, band.output_ids)
            rows += [(f"family/{family.id}/e{band.level}/{name}", value, unit)
                     for (name, unit), value in zip(BAND_FIELDS, values)]
    return rows


def reference_outcome_fields(schedule, base, old_variance, counts, settled, *, stored_guards_pass):
    """work/results rows: totals, every band in schedule order, settlement."""
    from reference.py.nacre_ref.outcome import score_outcomes
    from reference.py.nacre_ref.scorer import F

    (before, after), standard_error, guards = score_outcomes(schedule, base, old_variance, counts)
    q = 16 * sum(band.quota * (1 if band.family.class_ else 4) for band in schedule.bands)
    variance, bands = old_variance, []
    for band, (wins, losses, both) in zip(schedule.bands, counts):
        p, n = (1 if band.family.class_ else 4), band.quota
        numerator = (F * p) ** 2 * (n * (wins + losses) - (wins - losses) ** 2)
        ceiling = -(-numerator // ((n - 1) * q * q))
        variance += ceiling
        values = (wins, losses, both, n - wins - losses - both, ceiling, int(64 * (wins - losses) < -n))
        bands += [(f"outcome/{band.family.id}/e{band.level}/{name}", value, unit)
                  for (name, unit), value in zip(BAND_OUTCOME_FIELDS, values)]
    totals = (before, after, after - before, standard_error, variance, int(stored_guards_pass and guards))
    rows = [(name, value, unit) for (name, unit), value in zip(OUTCOME_FIELDS, totals)] + bands
    if settled is not None:
        rows += [(name, value, unit) for (name, unit), value in zip(SETTLED_FIELDS, settled)]
    return rows


def operator_digest(rows):
    from reference.py.nacre_ref.nbe import H

    return H("api-object", "".join(f"{name}\t{value}\t{unit}\n" for name, value, unit in rows).encode()).hex()


class ExamPlanInterface(TestCase):
    def test_outcome_totals_include_the_stored_guard_veto(self):
        from reference.py.nacre_ref.outcome import Family, Plan, Registry

        registry = Registry(tuple(Family(family.id, family.generator, family.class_, family.id == 0)
                                  for family in Registry.launch().families))
        schedule = Plan(1, (0,) * 32).schedule(registry)
        for stored_guards_pass in (True, False):
            rows = reference_outcome_fields(schedule, (0, 0), 0, [(0, 0, 0)], None,
                                            stored_guards_pass=stored_guards_pass)
            values = {name: value for name, value, _ in rows}
            self.assertEqual(values["outcome/0/e0/veto"], 0)
            self.assertEqual(values["outcome/guards_pass"], int(stored_guards_pass))

    def test_rows_and_shape_match_the_spec_text(self):
        by_name = {row.name: row for row in OPERATIONS}
        self.assertEqual(SCHEMAS["ExamPlan"], _spec_shape("ExamPlan"))
        self.assertEqual(SCHEMAS["Deadline"], _spec_shape("Deadline"))
        for name in ("exam/plan", "exam/view", "chain/item-proof"):
            with self.subTest(operation=name):
                role, fields, result = _spec_operation(name)
                row = by_name[name]
                self.assertEqual((row.role, row.fields, row.result), (role, fields, result))
                self.assertFalse(row.money_sensitive)
        self.assertEqual(by_name["chain/item-proof"].fields[1:],
                         (Field("comparison", "N", True), Field("position", "N", True)))
        names = [row.name for row in OPERATIONS]
        self.assertEqual(names.index("exam/plan"), names.index("exam/view") + 1)
        self.assertIn("On the prepared interface use N for item positions even on older\ntargets.",
                      _spec_text())
        for binding, spelling in (("http", "/v1/exam/plan"), ("cli", "nacre exam plan"),
                                  ("mcp", "nacre_exam_plan")):
            self.assertIs(dict(binding_entries(binding))[spelling], by_name["exam/plan"])
        filing = by_name["chain/dispute"]
        self.assertEqual((filing.role, filing.action_tag, filing.human_guarded), ("H", 55, True))

    def test_policy_zero_is_disabled_null_with_1544_rows(self):
        record, cancelled = reference_exam_plan(_source(744, 744, 744), 744, _terms())
        self.assertEqual(list(record), [field.split(":")[0] for field in
                                        _split_fields(SCHEMAS["ExamPlan"][1:-1])])
        self.assertEqual((record["enabled"], record["plan"], record["rows"], record["draw"], cancelled),
                         (False, None, "1544", None, False))
        self.assertEqual(record["deadline"], dict(anchor=_block(743), start="744", trial="3", seal="745",
                                                  draw_height="748", first="751", last="761"))
        draw = "33" * 32
        for height, verified, expected in ((749, 749, None), (750, 749, None), (750, 750, draw),
                                           (761, 761, draw)):
            record, _ = reference_exam_plan(_source(height, verified, 744), 744, _terms(draw=draw))
            self.assertEqual(record["draw"], expected, (height, verified))
        for transition, expected in ((745, True), (761, True), (762, False)):
            record, cancelled = reference_exam_plan(_source(770, 770, 744, transition), 744, _terms(draw=draw))
            self.assertEqual((cancelled, record["draw"]), (expected, None if expected else draw))
        with self.assertRaisesRegex(PlanError, "not-found"):
            reference_exam_plan(_source(770, 770, 744, 744), 744, _terms())

    def test_active_plan_keeps_levels_at_zero_scale(self):
        from reference.py.nacre_ref.outcome import Plan

        registry = _roster(lambda i: i != 7)
        levels = [0] * 32
        levels[3], levels[7] = 3, 5
        plan = Plan(0, levels)
        raw = b"\x02\x00" + (0).to_bytes(4, "little") + b"\x20" + bytes(levels)
        self.assertEqual((plan.encode(registry), len(raw)), (raw, 39))
        record, _ = reference_exam_plan(_source(20, 20, 20), 20,
                                        _terms(anchor=_block(19), start=20, plan=(registry, plan)))
        self.assertEqual(base64.urlsafe_b64decode(record["plan"] + "=" * (-len(record["plan"]) % 4)), raw)
        self.assertEqual((record["enabled"], record["rows"], record["draw"]), (True, "1544", None))
        for enabled, level, rows in ((lambda i: True, 0, 2664), (lambda i: True, 2, 2664),
                                     (lambda i: i != 7, 0, 2632), (lambda i: i == 3, 0, 1672)):
            registry = _roster(enabled)
            plan = Plan(2, [level] + [0] * 31)
            self.assertEqual(plan.schedule(registry).rows, rows)
            self.assertEqual(plan.schedule(registry).score_bytes(), 66 + 2 + 9 * rows + 1792)
        self.assertEqual([Plan(2, [0] * 32).schedule(_roster(lambda i: True)).score_bytes()], [25836])

    def test_errors_and_branch(self):
        terms = _terms(anchor=_block(19), start=20)

        def code(source, start, terms):
            with self.assertRaises(PlanError) as caught:
                reference_exam_plan(source, start, terms)
            return str(caught.exception)

        self.assertEqual(code(_source(20, 20, 20), 0, terms), "not-found")
        self.assertEqual(code(_source(18, 18, 20), 20, terms), "not-found")
        reference_exam_plan(_source(19, 19, 20), 20, terms)
        self.assertEqual(code(_source(25, 18, 20), 20, terms), "unverified")
        reference_exam_plan(_source(25, 19, 20), 20, terms)
        self.assertEqual(code(_source(25, 25, 20), 20, None), "missing-data")
        self.assertEqual(code(dict(_source(25, 25, 20), anchor=None), 20, terms), "missing-data")
        self.assertEqual(code(dict(_source(25, 25, 20), net=(NET[0] + 1, 0)), 20, terms), "wrong-branch")
        self.assertEqual(code(dict(_source(25, 25, 20), net=(NET[0], 1)), 20, terms), "wrong-branch")
        reorged = _block(19)[:-2] + "b1"
        self.assertEqual(code(dict(_source(25, 25, 20), anchor=reorged), 20, terms), "wrong-branch")
        self.assertEqual(code(_source(25, 25, 21), 21, terms), "wrong-branch")
        self.assertEqual(code(_source(25, 25, 20), 20, dict(terms, released_for=21)), "wrong-branch")
        self.assertEqual(code(_source(18, 10, 20), 20, None), "not-found")
        self.assertEqual(code(_source(25, 10, 20), 20, None), "unverified")

    def test_plan_and_compact_filing_framing(self):
        from reference.py.nacre_ref.outcome import BASE_DRAW_BYTES, MAX_FAMILIES

        def plan(scale, levels):
            from reference.py.nacre_ref.nbe import varint

            return b"\x02\x00" + scale.to_bytes(4, "little") + varint(len(levels)) + bytes(levels)

        levels = [0] * 32
        levels[3], levels[7] = 2, 5
        self.assertEqual((MAX_FAMILIES, 6 + 3 + MAX_FAMILIES, BASE_DRAW_BYTES + 6 + 3 + MAX_FAMILIES),
                         (87354, 87363, 200143))
        for scale in (0, 1, 2, 4096, 8192):
            self.assertEqual(reference_plan_framing(plan(scale, levels)), "ok")
        raw = plan(0, levels)
        for name, bad in (("version", b"\x01" + raw[1:]), ("level 8", raw[:-1] + b"\x08"),
                          ("scale 3", plan(3, levels)), ("scale 16384", plan(16384, levels)),
                          ("31 levels", plan(0, levels[:31])), ("trailing", raw + b"\x00"),
                          ("missing level", raw[:-1]), ("overlong count", raw[:6] + b"\xa0\x00" + raw[7:])):
            self.assertEqual(reference_plan_framing(bad), "invalid-argument", name)
        self.assertEqual(len(plan(8192, [0] * (MAX_FAMILIES - 1))), 87362)
        self.assertEqual(reference_plan_framing(plan(8192, [0] * (MAX_FAMILIES - 1))), "ok")
        self.assertEqual(reference_plan_framing(plan(8192, [0] * MAX_FAMILIES)), "ok")
        self.assertEqual(reference_plan_framing(plan(8192, [0] * (MAX_FAMILIES + 1))), "too-large")

        self.assertEqual((len(_compact(0)), len(_compact(64))), (86, 2134))
        for siblings in (0, 1, 12, 63, 64):
            self.assertEqual(reference_action_55(_compact(siblings)), "ok")
        self.assertEqual(reference_action_55(_compact(65)), "too-large")
        wrong_path = bytearray(_compact(12))
        wrong_path[67] = 2
        self.assertEqual(reference_action_55(bytes(wrong_path)), "invalid-argument")
        self.assertEqual(reference_action_55(_compact(12) + b"\x00"), "invalid-argument")
        self.assertEqual(reference_action_55(_compact(12)[:-1]), "invalid-argument")
        self.assertEqual(reference_action_55(b"\x37\x02\x00"), "legacy")
        self.assertEqual(reference_action_55(b"\x38" + _compact(1)[1:]), "invalid-argument")

    def test_item_proof_index_above_u32(self):
        from reference.py.nacre_ref.outcome import Family, MAX_FAMILIES, Plan, Registry

        registry = Registry(tuple(Family(i, class_=int(i == 3), enabled=True) for i in range(MAX_FAMILIES)))
        rows = Plan(8192, (0,) * MAX_FAMILIES).schedule(registry).rows
        self.assertEqual(rows, 11450058248)
        self.assertGreater(rows, 2**32)
        high = 2**32
        for comparison, position, index in ((1, 0, 0), (1, high - 1, high - 1), (1, high, high),
                                            (1, rows - 1, rows - 1), (2, 0, rows), (2, high, rows + high),
                                            (2, rows - 1, 2 * rows - 1)):
            self.assertEqual(reference_index(rows, 2, comparison, position), index)
        for comparison, position in ((1, rows), (2, rows), (3, 0), (0, 0), (1, U64)):
            with self.assertRaises(ValueError):
                reference_index(rows, 2, comparison, position)
        most = U64 // rows
        self.assertEqual(reference_index(rows, most, most, rows - 1), most * rows - 1)
        with self.assertRaises(OverflowError):
            reference_index(rows, most + 1, 1, 0)
        # Migration uses comparison 0 with m = 1; policy 0 range-checks at 1544.
        self.assertEqual(reference_index(STORED_ROWS, 1, 0, 1543, m=1), 1543)
        with self.assertRaises(ValueError):
            reference_index(STORED_ROWS, 1, 1, high)

    def test_operator_rows_follow_registry_and_band_order(self):
        from reference.py.nacre_ref.outcome import Plan

        registry = _roster(lambda i: i != 7)
        levels = [0] * 32
        levels[0], levels[3], levels[7] = 2, 1, 5
        plan = Plan(2, levels)
        rows = reference_plan_fields(registry, plan, 20)
        schedule = plan.schedule(registry)
        self.assertEqual(len(rows), 7 + 32 * len(FAMILY_FIELDS) + len(schedule.bands) * 5)
        self.assertEqual(rows[:7], [("plan/anchor", 19, "height"), ("plan/start", 20, "height"),
                                    ("plan/scale", 2, "scale"), ("plan/rows", 2632, "rows"),
                                    ("plan/families", 32, "families"), ("plan/enabled", 31, "families"),
                                    ("plan/next_update", 168, "height")])
        values = {name: value for name, value, _ in rows}
        self.assertEqual([values[f"family/7/{name}"] for name, _ in FAMILY_FIELDS],
                         [0, 1, 0, 0, 1, 5, 32, 0, 0, 16384, 4096])
        self.assertEqual((values["family/0/weight_numerator"], values["family/0/weight_denominator"]), (1, 496))
        self.assertEqual([values[f"family/0/e2/{name}"] for name, _ in BAND_FIELDS], [4, 16, 1560, 2048, 512])
        self.assertEqual([values[f"family/3/e1/{name}"] for name, _ in BAND_FIELDS][:1], [2])
        self.assertTrue(all(len(name.encode()) <= 128 for name, _, _ in rows))
        self.assertEqual([next_update(h) for h in (0, 167, 168, 743, 744)], [168, 168, 312, 744, 888])

        plan = Plan(2, [2] + [0] * 31)
        schedule = plan.schedule(registry)
        counts = [(0, 8, 4) if i == 1 else (band.quota // 2, 0, band.quota // 4)
                  for i, band in enumerate(schedule.bands)]
        outcome = reference_outcome_fields(schedule, (0, 0), 0, counts, (12, 4312, 4300, 625100000),
                                           stored_guards_pass=True)
        self.assertEqual(len(outcome), 6 + 6 * len(schedule.bands) + 4)
        values = {name: value for name, value, _ in outcome}
        self.assertEqual([values[f"outcome/0/e2/{name}"] for name in ("wins", "losses", "both_pass",
                                                                      "both_fail", "veto")], [0, 8, 4, 4, 1])
        self.assertEqual(values["outcome/guards_pass"], 0)
        # The same ordered rows as the Rust node, byte for byte.
        self.assertEqual(operator_digest(rows + outcome), OPERATOR_DIGEST)
