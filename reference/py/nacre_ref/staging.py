"""10 §2.1 predecessor-only validation of locally supplied proposal dependencies."""
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from hashlib import sha256
from heapq import merge
from json import dumps
from struct import iter_unpack
from sys import getsizeof
from types import MappingProxyType, SimpleNamespace

from . import admission, bounties, capacity, market, parameters, rewards, scorer, upgrade
from .catalog import (TEXT_POLICY, TEXT_QUOTAS, TEXT_SUITES_ID, Entry, Novelty, Policy1Catalog, QUOTAS, SEED,
                      SafetyCatalog, bucket_size_ok, normalized_id, quotas, safety_pool_policy)
from .consensus import Pending
from .edits import RECIPE_PARAMETERS
from .exam import SAFETY_GENERATOR, SAFETY_JOBS, stage_suite_problem
from .guards import fixture_text
from .model import MAX_U64, MAX_U128, Model, PINS, TOKENIZER, V
from .nbe import H, Reader, V1, V2, require, root, u32, varint
from .network import BlockColumn, ExamApproval, FORMAT_VERSIONS, LEGACY_FORMATS, capacity_rules, format_versions
from .node_price import ScheduledPrice
from .node_stream import RetainedReservation
from .outcome import ExamBridge, Registry

TAGS = {16: "chunk", 17: "manifest", 24: "exam-blob", 25: "exam-source", 26: "exam-document",
        27: "exam-problem", 28: "exam-shard", 29: "exam-suites", 30: "exam-pool",
        32: "parameters", 33: "reward-table", 34: "tokenizer", 36: "scorer", 37: "coefficients",
        38: "inverse-root", 41: "rules", 42: "formats", 43: "upgrade-spec", 44: "format-definition",
        45: "migration", 46: "migration-transform", 73: "exam-bridge"}
DIRECT = (43, 42, 32, 34, 36, 30, 29, 33)
CATALOG_BYTES = dict(enumerate((16777222, 16384, 16777216, 1048576, 65541, 1048576, 1048576), 24))
CATALOG_SIZE = 1 << 44
CATALOG_OBJECTS = 1 << 28


class StagingCapacity(Pending):
    pass


def migration_preflight(parent, candidate, staged, successor, *, measured=None, diff=None, settings=None,
                        baseline=None, active=None, plan=None, catalog=None):
    """Spec 10 §6 with 06 §6.4. Both layouts under the predecessor terms price
    the parent's checked Plan on the installed registry. The candidate under the
    successor terms prices the Plan a successful outcome installs on the
    successor catalog's registry. Without a successor catalog the installed one
    carries unchanged."""
    from .replay import parent_service, prices, shortest_field

    if staged is None:
        raise Pending("10 §6 missing staged closure")
    baseline = parent.model if baseline is None else baseline
    active = parent.book if active is None else active
    rules = capacity_rules(active.settings) if active.settings != parent.book.settings else parent.controller.rules
    next_rules = capacity_rules(settings) if settings is not None else rules
    budget = prices(parent, rules=rules).block
    next_budget = prices(parent, rules=next_rules).block
    stage_limits = tuple(active.parameter(10, name) for name in ("StageBytes", "StageObjects", "StageParts"))
    diff = changes(baseline, candidate) if diff is None else diff
    require(len(staged) == 3 and all(0 <= n <= limit for n, limit in zip(staged, stage_limits, strict=True)),
            "migration staging")
    one = capacity.edit_limits(capacity.Capacity(), rules)
    require(0 <= diff[0] <= one.positions and 0 <= diff[1] <= one.raw, "migration footprint")
    registry = getattr(active.exams.base, "registry", None)
    if plan is None:
        plan = parent.outcome_plan()
    next_registry, next_plan = registry, plan
    if catalog is not None:
        next_registry = getattr(catalog, "registry", None)
        installed = parent.outcome_successor(catalog, parent.height + 1, settings=settings)
        next_plan = installed.plan if installed is not None else None

    def outcome(model, cap, terms, table, registry, plan):
        panel, service = capacity.layout_prices(model.profile)
        limits = capacity.edit_limits(parent.controller.capacity, terms)
        fitted = True
        if registry is not None:
            panel, fitted = scheduled_panel(model, registry, plan, parent.controller.capacity,
                                            table if table is not None else active.settings, terms)
        shortest = shortest_field(model.profile)
        require(fitted and diff[0] + 1 <= limits.positions and diff[1] + 2 * shortest <= limits.raw
                and limits.payload >= 76, "migration forward representation")
        return admission.MigrationOutcome(panel, service, shortest, fitted, limits, cap)

    kept = outcome(baseline, budget, rules, active.settings, registry, plan)
    held = outcome(candidate, budget, rules, active.settings, registry, plan)
    moved = outcome(candidate, min(budget, next_budget, successor.work), next_rules, settings, next_registry,
                    next_plan)
    actual = measured() if callable(measured) else measured
    panels = actual if actual is not None else tuple(capacity.layout_prices(model.profile)[0]
                                                     for model in (baseline, candidate))

    def check(outcomes):
        return admission.check_migration(staged, stage_limits, diff, panels, outcomes,
                                         historical_service=parent_service(parent), rules=rules)

    # The candidate under the predecessor terms and the parent's schedule, then
    # the existing pair of outcomes, with the same two measured small panels.
    check((kept, held))
    return check((kept, moved))


def scheduled_panel(model, registry, plan, live, table, rules):
    quote = ScheduledPrice(capacity.layout_work(model.profile), plan.schedule(registry),
                           effective=live, reveal_bytes=table[6, "RevealBytes"][0], rules=rules)
    return quote.worst[0], quote.slots() > 0


def changes(old, new):
    """10 §6. Merge the two manifests by logical owner, even across ordinal shifts."""
    a, b = old.profile, new.profile
    positions = sum(x != y for x, y in zip(a.configs[:-1], b.configs[:-1]))
    positions += (a.h != b.h) + abs(a.n-b.n) + (a.configs[-1] != b.configs[-1])
    raw = 0
    for name in a.ordinals.keys() | b.ordinals.keys():
        i, j = a.ordinals.get(name), b.ordinals.get(name)
        left = a.layout[i] if i is not None else None
        right = b.layout[j] if j is not None else None
        remapped = left != right or a.packed_axis(name) != b.packed_axis(name)
        if ".mlp.gate." in name and not remapped:
            index = -1 if name.startswith("mtp.") else int(name.split(".")[1])
            remapped = [e for e, _ in a.configs[index].slots] != [e for e, _ in b.configs[index].slots]
        for k in range(max(left.count if left else 0, right.count if right else 0)):
            if remapped or old.fields.get((i, k)) != new.fields.get((j, k)):
                positions += 1
                raw += sum(4*t.length(k) for t in (left, right) if t and k < t.count)
    return positions, raw


def catalog_difference(before, after):
    """Stream changed (family, old Member, new Member) tuples in family order."""
    def members(kind, bucket):
        return ((entry.family, (kind, entry.problem)) for entry in bucket)

    def ordered(catalog):
        return merge(*(members(k, bucket) for k, bucket in enumerate(catalog.entries)))

    old, new = ordered(before), ordered(after)
    left, right = next(old, None), next(new, None)
    while left is not None or right is not None:
        if right is None or (left is not None and left[0] < right[0]):
            yield left[0], left[1], None
            left = next(old, None)
        elif left is None or right[0] < left[0]:
            yield right[0], None, right[1]
            right = next(new, None)
        else:
            if left[1] != right[1]:
                yield left[0], left[1], right[1]
            left, right = next(old, None), next(new, None)


settings = parameters.decode


@dataclass(frozen=True)
class Checked:
    proposal_id: bytes
    predecessor: bytes
    successor: bytes
    parameters: bytes
    settings: dict
    caps: upgrade.Caps
    data: MappingProxyType
    visits: tuple
    catalog: object
    candidate: object
    unsupported: tuple
    initial: int
    catalog_check: "CatalogCheck"
    isolated_profile: bool = False
    admission: dict = field(default_factory=dict, compare=False, repr=False)

    @property
    def column(self):
        return BlockColumn.from_rules(self.settings, self.successor, self.parameters, self.catalog)

    @property
    def unsupported_for_replay(self):
        if self.column.version == 7 and not self.isolated_profile:
            return (*self.unsupported, parameters.BLOCK_VERSION)
        return self.unsupported

    def missing_generators(self):
        registry = getattr(self.catalog, "registry", None)
        if registry is None:
            return ()
        from .families import supports_family

        return tuple(family for family in registry.enabled
                     if not supports_family(family.id, family.generator, family.class_))

    def require_supported_families(self):
        missing = self.missing_generators()
        if missing:
            family = missing[0]
            raise Pending(f"unsupported outcome family {family.id} generator {family.generator} class {family.class_}")

    @property
    def profile(self):
        if parameters.OUTCOME_FLAG not in self.settings:
            return "legacy"
        return "active" if self.settings[parameters.OUTCOME_FLAG][0] else "prepared"

    @property
    def stage_usage(self):
        return (sum(n for _, n in self.visits), len(self.visits),
                sum(upgrade.staged_parts(n) for _, n in self.visits))

    def difference(self):
        return self.catalog_check.difference()

    def available(self, proposal_id, predecessor, base):
        require((proposal_id, predecessor, base) == (self.proposal_id, self.predecessor, self.catalog_check.prior.id),
                "checked proposal binding")
        for key, size in self.visits:
            raw = self.data.get(key)
            if raw is None or len(raw) != size or not authenticated(key, raw):
                raise Pending("10 §4 missing verified staging object")

    def preflight(self, parent, snapshot, h, *, measured=None, baseline=None):
        from .replay import parent_service, prices, shortest_field

        baseline = parent.model if baseline is None else baseline
        trial = self.settings[6, "TrialBlocks"][0]
        maturity = self.settings[7, "Maturity"][0]
        require(0 <= h <= MAX_U64 and h + trial + maturity <= MAX_U64, "successor deadline")
        for seal in snapshot.exams.pending.values():
            deadline = seal.deadline or (seal.trial.b if seal.trial else 0)
            require(0 < deadline <= MAX_U64 and deadline + seal.maturity <= MAX_U64, "origin seal deadline")
        require(self.caps.admits(parent.base, parent.target), "successor bounds")
        if not parent.improvements:
            require(self.caps.target[0] <= self.initial <= self.caps.target[1])
        if self.catalog.id != snapshot.exams.base.id:
            snapshot.exams.check_base(self.catalog)
        promised = max((contract.terms.ceiling for contract in snapshot.bounties.values()
                        if contract.gains is None and contract.terms.reveal_by >= h), default=0)
        if promised:
            require(bounties.reveal_fits(self.settings), "historical bounty filing units")
        historical_service = parent_service(parent)
        market.check_historical_service(parent, snapshot, h, historical_service,
                                        settings=self.settings, upgrade_check=True)
        if self.candidate is not None:
            market.check_historical_service(parent, snapshot, h, historical_service)
        difficulty = parent.outcome_successor(self.catalog, h)
        if self.candidate is None:
            panel, service = capacity.layout_prices(baseline.profile)
            rules = capacity_rules(self.settings)
            live = parent.controller.capacity
            budget = min(prices(parent).block, prices(parent, rules=rules).block, self.caps.work)
            if difficulty is not None:
                panel, fitted = scheduled_panel(baseline, self.catalog.registry, difficulty.plan, live,
                                                self.settings, rules)
                require(fitted, "scheduled comparison bytes")
            capacity.check_forward(panel, service, historical_service, budget,
                                   shortest_field(baseline.profile), text_bytes=self.caps.text,
                                   rules=rules)
            return 0, 0
        origin_units = min(snapshot.parameter(8, "TxUnits"), snapshot.parameter(7, "FeeLimit"))
        require(upgrade.filing_fits(self.settings, 196608, origin_units, large=True), "migration score filing units")
        positions, raw = changes(baseline, self.candidate)
        # Price the migration against the installed registry, which can differ
        # from both the parent's registry and the proposal's successor registry.
        installed = (difficulty if snapshot.exams.base.id == self.catalog.id
                     else parent.outcome_successor(snapshot.exams.base, h))
        migration_preflight(parent, self.candidate, self.stage_usage, self.caps, measured=measured,
                            diff=(positions, raw), settings=self.settings, baseline=baseline, active=snapshot,
                            plan=installed.plan if installed is not None else None, catalog=self.catalog)
        return positions, raw


class CatalogTraversal:
    """Check each authenticated object before adding its outgoing edges."""

    def __init__(self, pool, suites, decoder, *, registry=None, preserved_pool=None, prior_safety=None):
        self.pool, self.suites, self.decoder = pool, suites, decoder
        self.registry, self.preserved_pool = registry, preserved_pool
        self.prior_safety, self.safety = prior_safety, False
        self.pool_policy = 0
        self.novelty = Novelty()
        self.normalized_originals = {}
        self.shards, self.ranges, self.problems = {}, {}, {}
        self.sources, self.documents, self.blobs = {}, {}, {}
        self.families = set()
        self.total = 0
        self.entries = [{} for _ in QUOTAS]

    def visit(self, key, raw):
        kind, digest = key
        reader = Reader(raw, CATALOG_BYTES[kind])
        if kind == 30:
            self.safety = raw.startswith(b"\x04\x00")
            require(self.prior_safety is None or self.safety == self.prior_safety, "changed safety pool profile")
            require(not (self.safety and self.registry is not None), "mixed pool policies")
            version = b"\x04\x00" if self.safety else b"\x03\x00" if self.registry is not None else V2
            self.pool_policy = safety_pool_policy(raw) if self.safety else int(self.registry is not None)
        else:
            version = V2 if kind >= 27 else V1
        reader.version(version)
        if kind >= 29:
            edges = self.roster(kind, reader)
        elif kind == 28:
            edges = self.shard(digest, reader)
        elif kind == 27:
            edges = self.problem(digest, reader)
        elif kind == 26:
            edges = self.document(digest, reader)
        elif kind == 25:
            edges = self.source(digest, reader)
        else:
            self.blob(digest, reader)
            edges = ()
        reader.finish()
        if kind == 30 and self.safety:
            from .safety import stage

            stage(self.decoder())
        return edges

    def roster(self, kind, r):
        kinds = range(7) if kind == 30 else range(7, 25)
        # Suites can come before its Pool. The one text Suites root of policy 3 has 18 empty buckets.
        table = quotas(self.pool_policy) if kind == 30 else TEXT_QUOTAS if self.suites == TEXT_SUITES_ID else QUOTAS
        if kind == 30:
            self.wire = r.data
            require(r.take(3) == bytes((0, self.pool_policy, 0)), "pool selectors")
            require((self.pool_policy == TEXT_POLICY) == (self.suites == TEXT_SUITES_ID), "pool suites")
            if self.preserved_pool is not None:
                end = len(r.data) - self.registry.extension_bytes()
                require(memoryview(r.data)[5:end] == self.preserved_pool, "preserved loss buckets and Suites")
        require(r.count(18) == len(kinds), "bucket roster")
        edges = []
        for k in kinds:
            require(r.uint(1) == k, "bucket kind")
            size = r.uint(4)
            self.total += size
            require(bucket_size_ok(table[k], size) and self.total <= 1 << 22, "bucket size")
            require(r.count(1024, 32) == (size + 1023) // 1024, "shard count")
            for offset in range(0, size, 1024):
                shard = r.take(32)
                require(shard not in self.shards, "repeated shard")
                self.shards[shard] = k, offset, min(size - offset, 1024)
                edges.append((28, shard))
        if kind == 30:
            require(r.take(32) == self.suites, "pool suites")
            edges.append((29, self.suites))
            if self.safety:
                require(r.uint(2) == SAFETY_GENERATOR and r.uint(1) == SAFETY_JOBS, "safety pool generator/quota")
            elif self.registry is not None:
                self.registry.decode_extension(r.take(r.end - r.pos))
        return edges

    def shard(self, digest, r):
        k, offset, count = self.shards[digest]
        require(r.uint(1) == k and r.count(1024, 64) == count, "shard commitment")
        first = previous = None
        edges = []
        for _ in range(count):
            family, problem = r.take(32), r.take(32)
            require(family not in self.families and (previous is None or previous < family), "family order")
            require(problem not in self.problems, "repeated problem")
            self.families.add(family)
            self.problems[problem] = k, family
            edges.append((27, problem))
            first = family if first is None else first
            previous = family
        before = self.ranges.get((k, offset - 1024))
        after = self.ranges.get((k, offset + 1024))
        require((before is None or before[1] < first) and (after is None or previous < after[0]), "family order")
        self.ranges[k, offset] = first, previous
        return edges

    def problem(self, digest, r):
        k, family = self.problems[digest]
        require(r.take(32) == family, "problem family")
        sources = r.items(lambda: r.take(32), 4096, 32, True)
        require(sources and r.uint(1) == k, "problem kind/sources")
        for source in sources:
            if self.sources.setdefault(source, family) != family:
                self.sources[source] = None
        edges = [(25, source) for source in sources]
        if k < 7:
            document = r.take(32)
            edges_to_document = self.documents.setdefault(document, [])
            require(not edges_to_document or edges_to_document[0][3] == sources, "shared document source links")
            edges_to_document.append((k, family, digest, sources))
            edges.append((26, document))
        else:
            job = r.take(r.end - r.pos)
            if k == 14:
                self.tags = stage_suite_problem(k, job, self.decoder(), getattr(self, "tags", None))
            else:
                stage_suite_problem(k, job, self.decoder(), None)
            self.entries[k][family] = Entry(family, digest, job)
        return edges

    def document(self, digest, r):
        sources = r.items(lambda: r.take(32), 4096, 32, True)
        rendered = r.take(32)
        ids = r.items(lambda: r.uint(4), 1 << 21, 4)
        require(all(token < V for token in ids), "document ID")
        for k, family, problem, expected in self.documents[digest]:
            require(sources == expected and len(ids) >= (2048 if k == 6 else 160), "document links/length")
            self.entries[k][family] = Entry(family, problem, ids)
        self.novelty.arrays.add(tuple(ids))
        self.blobs.setdefault(rendered, set()).add("rendered")
        return [(24, rendered), *((25, source) for source in sources)]

    def source(self, digest, r):
        fields = [r.string(cap) for cap in (128, 2048, 256, 64, 2048)]
        notices, provenance, original = (r.take(32) for _ in range(3))
        transform = r.string(4096)
        require(all(fields) and transform, "empty source field")
        if self.decoder() is fixture_text:
            require(fields[0] == "T1" and fields[1].startswith("urn:t1:")
                    and transform == "t1-symbols-v1", "fixture source convention")
        family = self.sources[digest]
        require(family is not None, "source in multiple families")
        self.novelty.record_original(family, original)
        edges = []
        for role, blob in zip(("notices", "provenance", "original"), (notices, provenance, original)):
            self.blobs.setdefault(blob, set()).add(role)
            edges.append((24, blob))
        return edges

    def blob(self, digest, r):
        raw = r.blob(1 << 24)
        require(raw, "empty blob")
        roles = self.blobs[digest]
        if "rendered" in roles:
            raw.decode()
        if roles & {"original", "rendered"}:
            normalized = normalized_id(raw)
            self.novelty.ids.add(digest)
            self.novelty.copies.add(normalized)
            if self.registry is not None and "original" in roles:
                self.normalized_originals.setdefault(normalized, set()).add(self.novelty.originals[digest])
        if self.decoder() is fixture_text:
            if "notices" in roles:
                require(raw == b"Apache-2.0/T1/TEST-ONLY", "fixture notice")
            if "provenance" in roles:
                require(len(raw) == 37 and raw[:32] == SEED and raw[32] < 25, "fixture generator input")

    def finish(self, steps, counterparts):
        self.novelty.ids.update(self.families)
        entries = [[bucket[family] for family in sorted(bucket)] for bucket in self.entries]
        if self.registry is not None:
            return Policy1Catalog.from_checked(self.pool, self.suites, self.wire, self.registry, counterparts,
                                               entries, self.novelty, self.normalized_originals, self.decoder(), steps)
        if self.safety:
            buckets = tuple(tuple(replace(entry, data=tuple(entry.data)) if isinstance(entry.data, list) else entry
                                  for entry in bucket) for bucket in entries)
            return SafetyCatalog(self.pool, self.suites, self.wire, buckets, self.novelty.freeze(),
                                 self.decoder(), steps, pool_policy=self.pool_policy)
        return SimpleNamespace(id=self.pool, suites=self.suites, entries=entries,
                               novelty=self.novelty, decode=self.decoder(), registry=None, checked_steps=steps)


def _catalog(pool, guards, parsed, decode):
    def read(key):
        raw = parsed(key) if callable(parsed) else parsed[key]
        require(authenticated(key, raw), "catalog digest")
        return raw

    return _check_catalog(pool, guards, decode, read).completed()


def _document(data):
    require(0 < len(data) <= 1048576, "DocumentBytes")
    data.decode("utf-8")


def _check_notation_tokenizer(data):
    """Verify the single-byte rows of the exact 01-pinned ByteLevel vocabulary."""
    decoder = b'"decoder": {\n    "type": "ByteLevel",'
    vocab = b'"vocab": {\n'
    begin = data.index(vocab) + len(vocab)
    graphic = b"".join(f"      {dumps(chr(a))}: {a-33},\n".encode() for a in range(33, 127))
    require(decoder in data and data.startswith(graphic, begin), "notation graphic byte mapping")
    # ByteLevel represents a literal space as U+0120 in the ordinary vocabulary.
    space = b'\n      "\xc4\xa0": 220,'
    require(data.find(space, begin + len(graphic) - 1, data.index(b'"merges":', begin)) != -1,
            "notation space mapping")


def _edges(kind, data, *, versions=FORMAT_VERSIONS, manifest_version=V1):
    """Derive typed outgoing edges from the authenticated object, never from a caller inventory."""
    if kind == 33:
        require(data == rewards.table(), "predecessor RewardTable 2")
        return
    if kind == 17:
        _, lengths = Model.inventory(data)
        yield from ((16, digest) for digest in lengths)
        return
    if kind in (35, 43, 44, 46):
        if kind != 35:
            _document(data)
        else:
            require(len(data) in {size for size, _ in PINS}, "tokenizer file length")
        return
    expected = {36: scorer.SCORER2 if manifest_version == V2 else scorer.SCORER,
                37: scorer.COEFFICIENTS,
                38: scorer.INVERSE2 if manifest_version == V2 else scorer.INVERSE}
    if kind in expected:
        require(data == expected[kind], "predecessor scorer table")
        if kind != 36:
            return
    r = Reader(data)
    r.version(V2 if 27 <= kind <= 30 else V1)
    if kind == 42:
        require(r.count(len(versions), 35) == len(versions), "format count")
        for i, version in enumerate(versions):
            require(r.uint(1) == i and r.uint(2) == version, "predecessor file selector")
            yield 44, r.take(32)
        require(r.take(2) == bytes(2))
    elif kind == 34:
        require(data == TOKENIZER, "predecessor tokenizer")
        r.tag((0,))
        for size, digest in PINS:
            require(r.uint(8) == size and r.take(32) == bytes.fromhex(digest))
            yield 35, bytes.fromhex(digest)
    elif kind == 36:
        yield 37, r.take(32)
        yield 38, r.take(32)
        require(r.take(4) == manifest_version * 2)
    elif kind == 45:
        r.take(32)
        yield 17, r.take(32)
        yield 46, r.take(32)
        r.take(80)
        r.tag((0,))
    else:
        return
    r.finish()


def _candidate_inventory(data, artifact, rules, manifest, predecessor):
    m = Reader(data[45, artifact])
    m.version()
    require(m.take(32) == rules and m.take(32) == manifest)
    m.take(32)  # The typed closure visits the transform separately.
    require(m.take(32) == rules)
    raw = data[17, manifest]
    profile, lengths = Model.inventory(raw)
    require((profile.tag, profile.format) == (predecessor.tag, predecessor.format), "migration comparison profile")
    ordered = sorted(lengths.items())
    require(m.take(32) == root(key+u32(n) for key, n in ordered))
    sizes = [len(raw), *(2 + len(varint(n)) + n for _, n in ordered)]
    require(m.uint(8) == sum(sizes) and m.uint(8) == sum((n+1048575)//1048576 for n in sizes))
    require(m.uint(1) == 0)
    m.finish()
    return profile, raw, ordered


def _candidate(data, inventory):
    profile, raw, lengths = inventory
    chunks = {}
    for digest, length in lengths:
        r = Reader(data[16, digest])
        r.version()
        chunks[digest] = r.blob(262144)
        require(len(chunks[digest]) == length)
        r.finish()
    model = Model.restore(profile, raw, chunks)
    if profile.tag != 1:
        raise Pending("10 §6 non-tiny migration requires a supported comparison scorer")
    return model


class _ActiveCopies(dict):
    admission = None


def _active(network, book, *, hold=None):
    if book.active_data:
        return book.active_data
    if not getattr(network, "trace", None):
        raise Pending("10 §2.1 active closure")
    kinds = {tag: k for k, tag in TAGS.items()}
    rows = network.trace["objects"]
    with ExitStack() as storage:
        if hold is not None:
            memory = sum(320 + len(row["nbe"]) // 2 for row in rows if row["tag"] in kinds)
            storage.enter_context(hold(memory))
        active = _ActiveCopies(((kinds[row["tag"]], bytes.fromhex(row["id"])), bytes.fromhex(row["nbe"]))
                               for row in rows if row["tag"] in kinds)
        if hold is not None:
            active.admission = RetainedReservation(storage.pop_all())
        return active


def _posting_active(postings, book):
    if book.active_data:
        return book.active_data
    if postings.active_copies is None:
        postings.active_copies = _active(postings.network, book, hold=getattr(postings.objects, "hold", None))
    return postings.active_copies


def authenticated(key, raw):
    if raw is None:
        return False
    kind, digest = key
    if kind == 16:
        try:
            chunk = Reader(raw, 262149)
            chunk.version()
            payload = chunk.blob(262144)
            chunk.finish()
        except ValueError:
            return False
        return H("chunk", payload) == digest
    return (sha256(raw).digest() if kind == 35 else H(TAGS[kind], raw)) == digest


def _object(objects, active, key):
    raw = active.get(key)
    if authenticated(key, raw):
        return raw
    if hasattr(objects, "read_authenticated"):
        raw = objects.read_authenticated(key)
    else:
        raw = objects.get(key)
        if not authenticated(key, raw):
            raw = None
    if raw is None:
        raise Pending(f"10 §2.1 unavailable kind {key[0]} {key[1].hex()}")
    return raw


@dataclass(frozen=True)
class ProposalRoots:
    kind: int
    successor: bytes
    artifact: bytes | None
    old: dict
    direct: dict
    versions: tuple
    prior_registry: Registry | None
    registry: Registry | None
    approval: ExamApproval | None
    counterparts: frozenset

    @property
    def legacy(self):
        return self.old[42] == LEGACY_FORMATS

    def catalog_key(self, rules):
        # The predecessor Pool pin supplies the bytes for the preservation check.
        return (rules, self.old[30], self.direct[30], self.direct[29], self.direct[34],
                self.kind, self.registry, self.approval is not None, self.counterparts)


def check_family_definitions(registry, formats, network):
    """Check the full roster against the predecessor's installed definitions."""
    definitions = {(family.id, family.generator, family.class_) for family in Registry.launch().families}
    test = getattr(network, "_test_profile", None)
    if test is not None and formats == test.formats:
        definitions.update(test.family_definitions)
    for family in registry.families:
        require((family.id, family.generator, family.class_) in definitions,
                f"unsupported outcome definition {family.id} generator {family.generator} class {family.class_}")


def _roots(proposal, rules, previous, visit, network, base_catalog):
    r = Reader(proposal)
    r.version()
    kind = r.tag((0, 1, 2))
    r.string(120)
    spec, base, successor = r.take(32), r.take(32), r.take(32)
    artifact = r.option(lambda: r.take(32))
    roots = r.items(lambda: r.take(32), 64, 32, True)
    require(base == rules != successor)
    require((artifact is not None) == (kind == 2), "proposal artifact")
    old = {k: previous[34+32*i:66+32*i] for i, k in enumerate(DIRECT)}
    versions = format_versions(old[42], network)
    body = Reader(visit((41, successor)))
    body.version()
    require(body.take(32) == rules)
    direct = {k: body.take(32) for k in DIRECT}
    bridge = body.option(lambda: body.take(32))
    body.finish()
    require(direct[43] == spec and all(direct[k] == old[k] for k in (42, 33, 34, 36)), "successor role binding")
    prior_registry = getattr(base_catalog, "registry", None)
    counterparts = getattr(base_catalog, "counterparts", frozenset())
    registry, approval = prior_registry, None
    if bridge is not None:
        require(kind == 0 and artifact is None, "exam bridge requires Rules")
        test = getattr(network, "_test_profile", None)
        require(test is not None and old[42] == test.formats, "no approved answer credit activation")
        approval = next((pin for pin in test.approvals
                         if (pin.prior_pool, pin.pool, pin.spec) == (old[30], direct[30], spec)), None)
        require(approval is not None, "unapproved exam bridge change")
        (prior_registry or Registry.launch()).check_successor(approval.registry, rules_upgrade=True)
        require(prior_registry != approval.registry, "unchanged outcome registry")
        require(direct[29] == old[29], "exam bridge Suites")
        if prior_registry is not None:
            require(direct[32] == old[32], "registry change parameters")
        registry = approval.registry
        counterparts = test.counterparts
        direct[73] = bridge
    elif prior_registry is not None and kind != 1:
        require(direct[30] == old[30] and direct[29] == old[29], "outcome Pool change requires a bridge")
    if kind == 1:
        require(direct[32] == old[32], "RuleData parameters")
    if artifact is not None:
        require(direct[30] == old[30] and direct[29] == old[29], "migration bridge")
        direct[45] = artifact
    if registry is not None:
        check_family_definitions(registry, old[42], network)
    require(roots == sorted({successor, *direct.values()}), "direct roots")
    require(direct[30] != old[30] or direct[29] == old[29], "pool suites")
    return ProposalRoots(kind, successor, artifact, old, direct, versions, prior_registry, registry,
                         approval, counterparts)


@dataclass(frozen=True)
class CatalogCheck:
    steps: MappingProxyType
    catalog: object = None
    failure: tuple | None = None
    key: tuple | None = None
    prior: object = None
    admission: object = field(default=None, compare=False, repr=False)

    def stop(self):
        _, error, message = self.failure
        raise error(message)

    def edges(self, key, size):
        require(self.steps[key][0] == size, "ambiguous staged length")
        if self.failure is not None and self.failure[0] == key:
            self.stop()
        return self.steps[key][1]

    def completed(self):
        if self.failure is not None:
            self.stop()
        return self.catalog

    def difference(self):
        catalog = self.completed()
        if self.prior.id == catalog.id:
            return iter(())
        return catalog_difference(self.prior, catalog)


def _check_catalog(pool, guards, decode, read, *, key=None, prior=None, registry=None, preserved_pool=None,
                   counterparts=frozenset(), admit=None):
    traversal = CatalogTraversal(pool, guards, lambda: decode, registry=registry, preserved_pool=preserved_pool,
                                 prior_safety=isinstance(prior, SafetyCatalog) if prior is not None else None)
    frontier = {(29, guards), (30, pool)}
    steps = {}
    size = 0
    current = None
    with ExitStack() as decoded:
        try:
            while frontier:
                following = set()
                for current in sorted(frontier):
                    raw = bytes(read(current))
                    if admit is not None:
                        admit(decoded, current, raw)
                    size += len(raw)
                    steps[current] = len(raw), ()
                    require(size <= CATALOG_SIZE and len(steps) <= CATALOG_OBJECTS, "catalog cap")
                    edges = tuple(traversal.visit(current, raw))
                    steps[current] = len(raw), edges
                    following.update(edges)
                frontier = following - steps.keys()
            current = None
            steps = MappingProxyType(steps)
            catalog = traversal.finish(steps, counterparts)
            debit = RetainedReservation(decoded.pop_all()) if admit is not None else None
            if debit is not None:
                if isinstance(catalog, (Policy1Catalog, SafetyCatalog)):
                    catalog = replace(catalog, _admission=debit)
                else:
                    catalog._admission = debit
            return CatalogCheck(steps, catalog, key=key, prior=prior, admission=debit)
        except (ValueError, Pending) as error:
            if isinstance(error, StagingCapacity):
                error_type = StagingCapacity
            else:
                error_type = Pending if isinstance(error, Pending) else ValueError
            debit = RetainedReservation(decoded.pop_all()) if admit is not None else None
            return CatalogCheck(MappingProxyType(steps), failure=(current, error_type, str(error)), key=key,
                                prior=prior, admission=debit)


def prepare_catalog(postings, book, proposal, rules, *, speculative=False):
    """Check a catalog without touching block meters or proposal state."""
    objects = postings.prefetch if speculative else postings.objects
    try:
        active = _posting_active(postings, book)
        def read(key):
            return _object(objects, active, key)
        base = book.exams.base
        roots = _roots(proposal, rules, read((41, rules)), read, postings.network, base)
        preserved_pool = None
        if roots.approval is not None:
            prior_pool = read((30, roots.old[30]))
            end = len(prior_pool) - (roots.prior_registry.extension_bytes() if roots.prior_registry else 0)
            preserved_pool = memoryview(prior_pool)[5:end]
    except (ValueError, Pending) as error:
        # The posting will determine if and when it reaches these inputs.
        if speculative and isinstance(error, StagingCapacity):
            raise
        return
    key = roots.catalog_key(rules)
    cached = postings.catalogs.get(key)
    if cached is not None:
        if cached.failure is None or not issubclass(cached.failure[1], Pending):
            return
    pool, guards = roots.direct[30], roots.direct[29]
    if (pool, guards) == (base.id, base.suites) and hasattr(base, "checked_steps") and preserved_pool is None:
        require(roots.registry == getattr(base, "registry", None)
                and roots.counterparts == getattr(base, "counterparts", frozenset()), "checked catalog pins")
        postings.catalogs[key] = CatalogCheck(base.checked_steps, base, key=key, prior=base)
        return
    for checked in book.staged.values():
        if checked.catalog_check.key == key:
            postings.catalogs[key] = checked.catalog_check
            return
    hold = getattr(objects, "hold", None)

    def admit(stack, key, raw):
        if key in active:
            # An installed object supplies the existing bytes. Traversal still
            # needs its new entries, decoded fields and visit bookkeeping.
            stack.enter_context(hold(objects.object_memory(key, raw) - getsizeof(raw)))

    checked = _check_catalog(pool, guards, getattr(base, "decode", fixture_text), read, key=key, prior=base,
                             registry=roots.registry, preserved_pool=preserved_pool, counterparts=roots.counterparts,
                             admit=admit if hold is not None else None)
    if speculative and checked.failure is not None and checked.failure[1] is StagingCapacity:
        checked.stop()
    postings.catalogs[key] = checked


def validate(postings, book, p, proposal, rules):
    baseline = postings.baseline if postings.baseline is not None else p.model
    if baseline.profile.tag != 1:
        raise Pending("10 §2.1 unsupported predecessor profile")
    active = _posting_active(postings, book)
    data, lengths = {}, {}
    stage = postings.stage
    current_bytes = current_parts = catalog_bytes = catalog_objects = 0

    def visit(key):
        nonlocal current_bytes, current_parts, catalog_bytes, catalog_objects
        k, _ = key
        raw = _object(postings.objects, active, key)
        n = len(raw)
        current_bytes += n
        current_parts += upgrade.staged_parts(n)
        require(current_bytes <= stage.caps[0] and len(data) < stage.caps[1] and current_parts <= stage.caps[2],
                "proposal cap")
        if k in CATALOG_BYTES:
            catalog_bytes += n
            catalog_objects += 1
            require(catalog_bytes <= CATALOG_SIZE and catalog_objects <= CATALOG_OBJECTS, "catalog cap")
        stage.charge(key, n)
        require(n > 0)
        data[key], lengths[key] = raw, n
        return raw

    previous = _object(postings.objects, active, (41, rules))
    roots = _roots(proposal, rules, previous, visit, postings.network, book.exams.base)
    direct = roots.direct
    checked = postings.catalogs.get(roots.catalog_key(rules))
    if checked is None:
        raise Pending("10 §2.1 checked catalog")
    raw_prior = _object(postings.objects, active, (32, roots.old[32]))
    # An archived prepared origin keeps the windowed work row; its successor uses the same schema.
    historical = not roots.legacy and parameters.windowed(raw_prior)
    prior = settings(raw_prior, legacy=roots.legacy, historical=historical)
    require(prior.get(parameters.OUTCOME_FLAG, (0,))[0] == int(roots.prior_registry is not None),
            "predecessor outcome profile")
    frontier = {(k, v) for k, v in direct.items()}
    inventory = None
    while frontier:
        following = set()
        for key in sorted(frontier):
            if key[0] in CATALOG_BYTES and key not in checked.steps:
                if checked.failure is not None and checked.failure[0] == key:
                    checked.stop()
                raise Pending("10 §2.1 incomplete checked catalog")
            raw = visit(key)
            if key[0] == 32:
                new = settings(raw, legacy=roots.legacy, historical=historical)
                enabled = new.get(parameters.OUTCOME_FLAG, (0,))[0]
                require(not enabled or roots.registry is not None, "no approved answer credit activation")
                require(enabled == int(roots.registry is not None), "parameter and Pool policy mismatch")
                if roots.approval is not None and roots.prior_registry is None:
                    require(prior.keys() == new.keys()
                            and {k for k in new if prior[k] != new[k]} == parameters.ENABLEMENT_ROWS,
                            "enablement parameter changes")
                if roots.approval is not None:
                    require((roots.old[32], key[1]) == (roots.approval.prior_parameters, roots.approval.parameters),
                            "exam bridge parameter pins")
                require(upgrade.compatible_work(prior, new))
            elif key[0] == 73:
                bridge = ExamBridge.decode(raw)
                require(bridge.prior == rules, "exam bridge predecessor")
                require(bridge.pool == direct[30], "exam bridge Pool")
                require(bridge.evidence == roots.approval.evidence, "exam bridge evidence pin")
                following.update(((30, bridge.pool), (43, bridge.evidence)))
            elif key[0] == 35:
                size = next((n for n, digest in PINS if bytes.fromhex(digest) == key[1]), None)
                require(len(raw) == size, "tokenizer file length")
                if roots.registry is not None and key[1] == bytes.fromhex(PINS[0][1]):
                    _check_notation_tokenizer(raw)
            elif key[0] == 45:
                require(raw[2:34] == rules and raw[98:130] == rules, "migration comparison rules")
                following.update(_edges(45, raw))
            elif key[0] == 17:
                inventory = _candidate_inventory(data, roots.artifact, rules, key[1], baseline.profile)
                chunk_lengths = dict(inventory[2])
                following.update((16, digest) for digest in chunk_lengths)
            elif key[0] == 16:
                chunk = Reader(raw, 262149)
                chunk.version()
                payload = chunk.blob(262144)
                require(len(payload) == chunk_lengths[key[1]], "chunk length")
                require(all(word & 0x7fffffff <= 0x41800000 for word, in iter_unpack("<I", payload)),
                        "invalid model weight")
                chunk.finish()
            elif key[0] in CATALOG_BYTES:
                following.update(checked.edges(key, len(raw)))
            else:
                following.update(_edges(key[0], raw, versions=roots.versions,
                                        manifest_version=baseline.profile.format))
        frontier = following-data.keys()
    catalog = checked.completed()
    live = {}
    for entry in book.staged.values():
        for key, raw in entry.data.items():
            n = len(raw)
            require(live.get(key, n) == n and (key not in active or len(active[key]) == n),
                    "ambiguous live length")
            if key not in active:
                live[key] = n
    for key, n in lengths.items():
        require(live.get(key, n) == n, "ambiguous live length")
        if key not in active:
            live[key] = n
    require(stage.fits(live), "live cap")
    allowed = {
        4: set(RECIPE_PARAMETERS.values()),
        5: {"ExamDelay"},
        6: {"Retain", "SamplePairs", "SampleNumerator", "SampleDenominator", "SampleMin",
            "Floor", "TargetMax", "InitialTarget", "Window", "HeaderBytes", "RevealBytes", "AuthorityBytes",
            "BlockTx", "TrialBlocks", "RegisterBlocks", "K", "Segments", "Steps", "StampBits", "FreeBits",
            "StructureBits"},
        7: {"Maturity", "BaseMin", "BaseMax", "FeeTarget", "FeeLimit", "Adjustment", "ScoreBond",
            "BondFactor", "ReporterNumerator", "ReporterDenominator", "CommitBase", "CommitUse",
            "CommitStructure", "FreeTrial"},
        10: {"StageBytes", "StageObjects", "StageParts"},
    }
    unsupported = tuple(k for k in new if prior.get(k) != new[k] and k[1] not in allowed.get(k[0], ())
                        and not (roots.approval is not None and k in parameters.ENABLEMENT_ROWS))
    caps = upgrade.Caps(work=MAX_U128, rate=(new[7, "BaseMin"][0], new[7, "BaseMax"][0]),
                        target=(new[6, "Floor"][0], new[6, "TargetMax"][0]), text=new[4, "TextBytes"][0])
    candidate = _candidate(data, inventory) if inventory else None
    test = getattr(postings.network, "_test_profile", None)
    debits = getattr(postings.objects, "debits", {})
    legacy = getattr(active, "admission", None)
    retained = {}
    for key in data:
        debit = debits.get(key) or book.active_admission.get(key) or legacy
        if debit is not None:
            retained[key] = debit
    if candidate is not None:
        candidate._staged_admission = tuple(debit for key, debit in retained.items() if key[0] == 16)
    return Checked(H("proposal", proposal), rules, roots.successor, direct[32], MappingProxyType(new), caps,
                   MappingProxyType(data), tuple(lengths.items()), catalog, candidate, unsupported,
                   new[6, "InitialTarget"][0], checked, test is not None and roots.old[42] == test.formats,
                   retained)
