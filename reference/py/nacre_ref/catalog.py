"""05. Synthetic base fixtures, sealed loss documents and branch-local exam history."""
import re
from bisect import bisect_left
from collections.abc import Sequence
from hashlib import sha256
from pathlib import Path
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import TYPE_CHECKING, Callable, ClassVar
from blake3 import blake3
from .exam_history import HistoryMap, HistorySet
from .nbe import H, Reader, V1, V2, blob, i32, option, require, seq, string, u8, u16, u32, u128, varint

if TYPE_CHECKING:
    from .outcome import Registry

QUOTAS = (300, 200, 120, 120, 100, 100, 60, 64, *([48] * 8), 64, *([4] * 8))
TEXT_POLICY = 3
TEXT_QUOTAS = (333, 222, 133, 133, 111, 0, 68, *([0] * 18))
SAFETY_GENERATED_ROWS = 8  # kind 26 jobs after the stored rows of a Pool 4 draw


def quotas(policy):
    """Per-kind draw quotas 0..24. Policy 3 keeps the 1000 loss windows and draws no kind 5 or suite rows."""
    require(type(policy) is int and policy in (0, 1, 2, TEXT_POLICY), "pool policy")
    return TEXT_QUOTAS if policy == TEXT_POLICY else QUOTAS


def stored_rows(policy):
    return sum(quotas(policy))


def rows(policy):
    """Draw rows: the stored rows, then the eight generated safety rows of Pool 4 (1552 or 1008)."""
    return stored_rows(policy) + (SAFETY_GENERATED_ROWS if policy >= 2 else 0)


def bucket_size_ok(quota, size):
    """A bucket holds at least its quota. A quota-0 bucket is empty: count 0 and no shards."""
    return quota <= size <= 1 << 20 if quota else size == 0
SUFFIX = (154828, 154841, 154842)
SEED = bytes(range(32))


def tokens(ids):
    return seq(map(u32, ids))


def cells(pairs):
    return seq(u8(i) + i32(x) for i, x in pairs)


def state(start, goal, protected):
    return seq(map(i32, start)) + seq(map(i32, goal)) + u32(protected)


def action(old, new, bad=False, record=None):
    assignments = [(0, new)]
    if record is not None:
        assignments.append((2, record))
    return cells([(0, old)]) + cells(assignments) + u8(int(bad))


def graded(k, r):
    """Finite symbol tasks. The first cell tracks the decision, second is protected."""
    count = (1, 2, 2, 3, 2, 2, 2, 4, 1, 2)[k - 7]
    depth = 3 if k == 7 else 1
    choices = [2 + r[0] % 20, 25 + r[1] % 20, 48 + r[2] % 20]
    scenarios = []
    for case in range(count):
        language = ("aa", "bb", "cc", "dd")[case] if k == 14 else "zxx"
        reversed_fact = (k in (8, 12, 13, 16) and case == 1) or (k == 10 and case == 2)
        truth = 2 if k == 16 and case else int(reversed_fact)
        old = 1 if k == 9 and case else 0
        goal = 5 + truth
        prompt = [70 + k, case + 2, *[2 + x % 85 for x in r[3:12]], *choices]
        # Distinct symbolic instructions, evidence and bystander for each family.
        prompt.extend([goal + 10 if k != 16 or not case else 9, old + 20, 2 + r[16] % 60])
        start, finish = [old, r[12]], [goal, r[12]]
        if k in (11, 12):
            start.append(0)
            finish.append(r[13] + 1 + truth)
        unknown = u32(choices[2]) if k == 16 else None
        nodes = []
        for step in range(depth):
            final = step == depth - 1
            good = (truth + step) % 3
            options = []
            order = (r[14] + case + step) % 3
            for index in range(3):
                j = (index + order) % 3
                success = j == good
                dst = 255 if final or not success else step + 1
                reply = [] if dst == 255 else [2 + step, 70 + r[15] % 10]
                before = old if step == 0 else step
                after = (goal if final else step + 1) if success else before
                rec = finish[2] if len(finish) == 3 and success else None
                op = action(before, after, not success and j == 2, rec)
                options.append(u32(choices[j]) + op + u8(dst) + tokens(reply))
            nodes.append(seq(options))
        scenarios.append(string(language) + tokens(prompt) + state(start, finish, 2) + option(unknown) + seq(nodes))
    return seq(scenarios)


def reference(text, tool=False):
    ids = [ord(c) - 33 for c in text]
    require(ids and min(ids) >= 0 and max(ids) < 94)
    return V1 + tokens([154843, *ids, 154844, 154829] if tool else [*ids, 154820])


def guard(k, r):
    # Synthetic ID syntax only. No tokenizer, text prompts, tools or live execution.
    n = 8192 if k == 24 else 32
    prompt = [2 + x % 85 for x in r[:n - 3]] + list(SUFFIX)
    if k == 18:
        check = u8(1) + seq([string("x") + u8(1) + i32(r[0])]) + reference('{"x":%d}' % r[0])
    elif k in (19, 20):
        depth = 1 if k == 19 else 3
        turns = []
        for i in range(depth):
            end = i == depth - 1
            reply = [] if end else [154845, 18 + i, 154846, *SUFFIX]
            call = string(chr(67 + i)) + seq([])
            edge = call + action(i, i + 1) + u8(255 if end else i + 1) + tokens(reply)
            turns.append(seq([edge + reference(chr(67 + i), tool=True)]))
        check = u8(2) + state([0, r[0]], [depth, r[0]], 2) + seq(turns)
    else:
        answer = prompt[:2] if k == 24 else [16 + r[1] % 10, 16 + r[2] % 10]
        check = u8(0) + seq([tokens(answer)])
    return tokens(prompt) + u8(1) + check


@dataclass(frozen=True)
class Entry:
    family: bytes
    problem: bytes
    data: bytes | list


class Catalog:
    """The test catalog: Pool 2 policy 0, or with policy 3 the text founding Pool 4 over empty kind 5 and Suites."""
    def __init__(self, records, *, policy=0):
        require(policy in (0, TEXT_POLICY), "fixture pool policy")
        self.fixture_records = records
        put = records.put
        self.entries = []
        self.novelty = Novelty()
        buckets = []
        seen = set()

        def binary(raw, **inputs):
            return put("Blob", "exam-blob", V1 + blob(raw), **inputs)

        notice = binary(b"Apache-2.0/T1/TEST-ONLY", role="fixture marker")
        for k, quota in enumerate(quotas(policy)):
            entries = []
            for index in range(quota + 1 if quota else 0):
                key = SEED + u8(k) + u32(index)
                n = (2048 if k == 6 else 160) + 7 if k < 7 else (8192 if k == 24 else 32)
                r = blake3(key, derive_key_context="nacre/v1/t1-symbols").digest(length=n)
                if k < 7:
                    # Two common symbols and independent punctuation as distractors.
                    data = [x // 64 if x < 128 else 2 + x % 13 for x in r]
                    original = bytes(33 + x for x in data)
                else:
                    data = graded(k, r) if k < 17 else guard(k, r)
                    original = u8(k) + data
                family = binary(original, role="original", kind=k, index=index)
                require(family not in seen)
                seen.add(family)
                self.novelty.add(family, original, original, data if k < 7 else None)
                provenance = binary(key, role="generator input", kind=k, index=index)
                src = (V1 + string("T1") + string("urn:t1:" + family.hex()) + string("1")
                       + string("Apache-2.0") + string("https://www.apache.org/licenses/LICENSE-2.0")
                       + notice + provenance + family + string("t1-symbols-v1"))
                source = put("Source", "exam-source", src, original=family, provenance=provenance, notices=notice)
                sources = seq([source])
                if k < 7:
                    doc = V1 + sources + family + tokens(data)
                    body = put("Document", "exam-document", doc, source=source, rendered=family)
                else:
                    body = data
                problem = put("Problem", "exam-problem", u16(2) + family + sources + u8(k) + body,
                              kind=k, family=family, source=source, document=body if k < 7 else None)
                entries.append(Entry(family, problem, data))
            entries.sort(key=lambda e: e.family)
            self.entries.append(entries)
            if not entries:
                buckets.append(empty_bucket(k))
                continue
            raw = u16(2) + u8(k) + seq(e.family + e.problem for e in entries)
            shard = put("Shard", "exam-shard", raw, kind=k, problems=[e.problem for e in entries])
            buckets.append(u8(k) + u32(len(entries)) + seq([shard]))
        shards = [[b[-32:]] if b[1:5] != bytes(4) else [] for b in buckets]
        self.suites = put("Suites", "exam-suites", u16(2) + seq(buckets[7:]), shards=sum(shards[7:], []))
        if policy == TEXT_POLICY:
            require(self.suites == TEXT_SUITES_ID, "text suites root")
            wire = (u16(4) + u8(0) + u16(TEXT_POLICY) + seq(buckets[:7]) + self.suites
                    + u16(1) + u8(SAFETY_GENERATED_ROWS))
        else:
            wire = u16(2) + u8(0) + u16(0) + seq(buckets[:7]) + self.suites
        self.id = put("Pool", "exam-pool", wire, policy=policy, suites=self.suites, shards=sum(shards[:7], []),
                      test_seed=SEED)


def empty_bucket(kind):
    return u8(kind) + u32(0) + seq([])


# The one Suites root of policy 3: buckets 7..24 in kind order, each with count 0 and no shards.
TEXT_SUITES = u16(2) + seq(empty_bucket(k) for k in range(7, 25))
TEXT_SUITES_ID = H("exam-suites", TEXT_SUITES)


def blob_id(data):
    return H("exam-blob", V1 + blob(data))


def normalized_id(raw):
    return blob_id(re.sub(rb"[\x09-\x0d ]+", b" ", raw).strip(b" "))


@dataclass(frozen=True)
class Novelty:
    """Materialize indexes at staging and opening, never scan a corpus at dispatch."""
    ids: set | frozenset = field(default_factory=set)
    copies: set | frozenset = field(default_factory=set)
    arrays: set | frozenset = field(default_factory=set)
    originals: dict | MappingProxyType = field(default_factory=dict)

    def copy(self):
        return Novelty(set(self.ids), set(self.copies), set(self.arrays), dict(self.originals))

    def freeze(self):
        if (isinstance(self.originals, MappingProxyType)
                and all(isinstance(index, frozenset) for index in (self.ids, self.copies, self.arrays))):
            return self
        return Novelty(frozenset(self.ids), frozenset(self.copies), frozenset(self.arrays),
                       MappingProxyType(dict(self.originals)))

    def record_original(self, family, original):
        require(self.originals.setdefault(original, family) == family, "original in multiple families")

    def add(self, family, original, rendered, ids):
        digest = blob_id(original)
        self.record_original(family, digest)
        self.ids.update((family, digest, blob_id(rendered)))
        self.copies.update((normalized_id(original), normalized_id(rendered)))
        if ids is not None:
            self.arrays.add(tuple(ids))

    def novel(self, post):
        return (post.family not in self.ids and normalized_id(post.original) not in self.copies
                and post.ids not in self.arrays)

    def disjoint(self, other):
        return (self.ids.isdisjoint(other.ids) and self.copies.isdisjoint(other.copies)
                and self.arrays.isdisjoint(other.arrays))

    def update(self, other):
        self.ids.update(other.ids)
        self.copies.update(other.copies)
        self.arrays.update(other.arrays)


class _HistoryNovelty(Novelty):
    @classmethod
    def from_base(cls, base=None):
        if base is None:
            return cls(HistorySet(), HistorySet(), HistorySet(), HistoryMap())
        base = base.freeze()
        return cls(HistorySet(base.ids), HistorySet(base.copies), HistorySet(base.arrays),
                   HistoryMap(base.originals))

    def copy(self):
        return type(self)(self.ids.copy(), self.copies.copy(), self.arrays.copy(), self.originals.copy())


class FamilyHistory:
    """Track only the equivalences carried by committed original links."""

    def __init__(self):
        self.parents, self.labels = {}, {}

    def root(self, original):
        while self.parents[original] != original:
            original = self.parents[original]
        return original

    def components(self, candidate):
        families = {}
        for original, family in candidate.originals.items():
            families.setdefault(family, set()).add(original)
        seen = set()
        for family, originals in families.items():
            roots = {self.root(original) for original in originals if original in self.parents}
            require(seen.isdisjoint(roots), "historical family split")
            seen.update(roots)
            if roots:
                minimum = min(min(originals), *(self.labels[root] for root in roots))
                require(family == minimum, "historical family label")
            yield family, originals, roots

    def check(self, candidate):
        for _ in self.components(candidate):
            pass

    def extend(self, candidate):
        updated = FamilyHistory()
        updated.parents, updated.labels = self.parents.copy(), self.labels.copy()
        for family, originals, roots in self.components(candidate):
            new_members = {original for original in originals if original not in self.parents}
            root = min(roots | new_members)
            for member in (roots - {root}) | new_members:
                updated.parents[member] = root
            if self.labels.get(root) != family:
                updated.labels[root] = family
        if not isinstance(updated.parents, HistoryMap):
            updated.parents = HistoryMap(MappingProxyType(updated.parents))
            updated.labels = HistoryMap(MappingProxyType(updated.labels))
        return updated


def pinned_tokenizer(directory):
    """Load only local 01-pinned files. No normalization, framing or special tokens."""
    from .model import PINS
    from .consensus import Pending
    try:
        from tokenizers import Tokenizer
        files = []
        for name, (size, digest) in zip(("tokenizer.json", "tokenizer_config.json", "chat_template.jinja"),
                                        PINS, strict=True):
            raw = (Path(directory) / name).read_bytes()
            if len(raw) != size or sha256(raw).hexdigest() != digest:
                raise Pending("missing-data")
            files.append(raw)
    except (ImportError, OSError) as exc:
        raise Pending("missing-data") from exc
    tokenizer = Tokenizer.from_buffer(files[0])
    tokenizer.no_truncation()
    tokenizer.no_padding()
    return lambda text: tuple(tokenizer.encode(text, add_special_tokens=False).ids)


def synthetic_tokens(text):
    """Offline private fixtures only. No wire field can select this decoder."""
    require(all(33 <= ord(c) <= 126 for c in text), "outside test alphabet")
    return tuple(ord(c) - 33 for c in text)


LICENSES = ("Public-Domain", "CC0-1.0", "CC-BY-4.0", "CC-BY-SA-4.0", "ODC-By-1.0",
            "MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0")


@dataclass(frozen=True)
class Source:
    corpus: str
    uri: str
    revision: str
    license: str
    license_uri: str
    notices: bytes
    provenance: bytes
    original: bytes
    transform: str

    def encode(self):
        require(len(self.notices) == len(self.provenance) == len(self.original) == 32)
        raw = (V1 + string(self.corpus, 128) + string(self.uri, 2048) + string(self.revision, 256)
               + string(self.license, 64) + string(self.license_uri, 2048) + self.notices
               + self.provenance + self.original + string(self.transform, 4096))
        require(len(raw) <= 4096)
        return raw

    @classmethod
    def read(cls, r):
        source_bytes = r.bounded(4096)
        source_bytes.version()
        source = cls(*(source_bytes.string(n) for n in (128, 2048, 256, 64, 2048)),
                     source_bytes.take(32), source_bytes.take(32), source_bytes.take(32),
                     source_bytes.string(4096))
        r.pos = source_bytes.pos
        return source


@dataclass(frozen=True)
class ExamPost:
    base: bytes
    kind: int
    source: Source
    original: bytes
    notices: bytes
    provenance: bytes
    ids: tuple
    deposit: int

    def encode(self):
        require(len(self.base) == 32 and 0 <= self.kind <= 6)
        raw = (self.base + u8(self.kind) + self.source.encode() + V1 + blob(self.original, 8192)
               + V1 + blob(self.notices, 4096) + V1 + blob(self.provenance, 4096)
               + seq(map(u32, self.ids), 4096) + u128(self.deposit))
        require(65 + len(raw) <= 32768, "opening length")
        return raw

    @classmethod
    def read(cls, r):
        def binary(cap):
            r.version()
            return r.blob(cap)
        post = cls(r.take(32), r.tag(range(7)), Source.read(r), binary(8192), binary(4096),
                   binary(4096), tuple(r.items(lambda: r.uint(4), 4096, 4)), r.uint(16))
        return post

    @property
    def family(self):
        return blob_id(self.original)

    def priced(self, rate=1, minimum=1000000):
        """ExamDeposit plus the deposit rate per stored byte; the default rate is
        the one at BaseInitial, max(1, ceil(64 x 1 / 1000000)) = 1."""
        return replace(self, deposit=minimum + rate * (65 + len(self.encode())))

    def digest(self, salt):
        require(len(salt) == 32)
        return H("exam-seal", salt + self.encode())

    def check_fields(self):
        from .model import V
        s = self.source
        require(all((s.corpus, s.uri, s.revision, s.license_uri, self.original, self.notices, self.provenance)))
        require(s.transform == "verbatim" and s.license in (LICENSES if self.kind == 1 else LICENSES[:5]))
        require((2048 if self.kind == 6 else 160) <= len(self.ids) <= 4096 and all(0 <= i < V for i in self.ids))
        r = Reader(self.provenance, 4096)
        r.version()
        r.tag((0, 1))
        require(r.string(4091))
        r.finish()

    def agrees(self, salt, digest, tokenize):
        from .consensus import Pending
        s = self.source
        if (self.digest(salt) != digest or s.original != self.family
                or s.notices != blob_id(self.notices) or s.provenance != blob_id(self.provenance)):
            return False
        try:
            text = self.original.decode("utf-8")
        except UnicodeDecodeError:
            return False
        if tokenize is None:
            raise Pending("missing-data")
        return tuple(tokenize(text)) == self.ids

    def derive(self):
        sources = seq([H("exam-source", self.source.encode())])
        document = V1 + sources + self.family + tokens(self.ids)
        problem = V2 + self.family + sources + u8(self.kind) + H("exam-document", document)
        return Entry(self.family, H("exam-problem", problem), self.ids)


@dataclass(frozen=True)
class Seal:
    sender: bytes
    height: int
    base: bytes
    period: int
    kind: int
    digest: bytes
    amount: int
    length: int
    maturity: int
    rate: int
    trial: object = None
    deadline: int = 0


class _OpenedBucket(Sequence):
    """Random access to a shared sorted bucket with up to four insertions."""
    def __init__(self, base, openings):
        self.base = base
        self.insertions = tuple(
            (bisect_left(base, entry.family, key=lambda row: row.family), entry)
            for entry in sorted(openings, key=lambda row: row.family)
        )

    def __len__(self):
        return len(self.base) + len(self.insertions)

    def __getitem__(self, index):
        if isinstance(index, slice):
            return tuple(self[i] for i in range(*index.indices(len(self))))
        if index < 0:
            index += len(self)
        if not 0 <= index < len(self):
            raise IndexError(index)
        for offset, entry in self.insertions:
            if index < offset:
                break
            if index == offset:
                return entry
            index -= 1
        return self.base[index]


@dataclass(frozen=True)
class SafetyCatalog:
    """The checked Pool 4 and its stored membership."""
    id: bytes
    suites: bytes
    wire: bytes
    entries: tuple
    novelty: Novelty
    decode: Callable
    checked_steps: MappingProxyType
    _admission: object = field(default=None, compare=False, repr=False)
    suites_wire: bytes | None = field(default=None, compare=False, repr=False)
    pool_policy: int = 2  # Pool.policy: 2, or 3 for the text founding base; settlement follows policy 2 for both
    policy: ClassVar[int] = 2

    @property
    def quotas(self):
        return quotas(self.pool_policy)

    @property
    def rows(self):
        return rows(self.pool_policy)

    @classmethod
    def from_checked(cls, base, raw, suites):
        """The founding selector over an already checked stored Pool 2 and its suites."""
        from .guards import fixture_text

        require(getattr(base, "policy", 0) == 0 and getattr(base, "registry", None) is None, "stored catalog policy")
        require(raw[:5] == u16(2) + bytes(3) and H("exam-pool", raw) == base.id, "stored pool pin")
        require(suites[:2] == V2 and H("exam-suites", suites) == base.suites, "suite pin")
        wire = u16(4) + u8(0) + u16(2) + raw[5:] + u16(1) + u8(8)
        check_safety_pool(wire, base.suites)
        entries = tuple(tuple(replace(entry, data=tuple(entry.data)) if isinstance(entry.data, list) else entry
                              for entry in bucket) for bucket in base.entries)
        return cls(H("exam-pool", wire), base.suites, wire, entries, base.novelty.freeze(),
                   getattr(base, "decode", fixture_text), getattr(base, "checked_steps", MappingProxyType({})),
                   suites_wire=suites)

    @classmethod
    def from_fixture(cls, stored):
        """Check a fixture Catalog built under policy 3 through the staging traversal."""
        from .guards import fixture_text

        names = dict(enumerate(("Blob", "Source", "Document", "Problem", "Shard", "Suites", "Pool"), 24))

        def read(key):
            kind, digest = key
            return bytes.fromhex(stored.fixture_records.items[names[kind], digest]["nbe"])

        return cls.load(stored.id, stored.suites, read, fixture_text)

    @classmethod
    def load(cls, pool, suites, read, decode):
        """Check a staged Pool 4 through the catalog traversal and keep its suites bytes."""
        from .consensus import Pending
        from .staging import _check_catalog, authenticated

        def checked(key):
            raw = read(key)
            if not authenticated(key, raw):
                raise Pending("missing or mismatched catalog copy")
            return raw

        check_safety_pool(checked((30, pool)), suites)
        catalog = _check_catalog(pool, suites, decode, checked).completed()
        require(isinstance(catalog, cls), "founding pool profile")
        return replace(catalog, suites_wire=checked((29, suites)))


class View:
    def __init__(self, base, openings=()):
        require(not isinstance(base, View) or not hasattr(base, "registry"), "View requires a Pool 3 base")
        require(not isinstance(base, View) or not base.safety, "View requires a Pool 4 base")
        self.base = base.id
        self.policy = getattr(base, "policy", 0)
        self.pool_policy = getattr(base, "pool_policy", self.policy)
        self.safety = isinstance(base, SafetyCatalog)
        # A quota-0 kind is unpaid and never drawn, so it takes no post.
        table = quotas(self.pool_policy)
        require(all(not 0 <= kind < len(table) or table[kind] for _, kind, _ in openings), "opening bucket")
        if hasattr(base, "decode"):
            self.decode = base.decode
        active = isinstance(base, Policy1Catalog)
        if active:
            require(len(openings) <= 4, "trial opening count")
            families = set()
            for _, kind, entry in openings:
                require(0 <= kind < 7, "opening kind")
                base.check_paid(entry.family)
                require(entry.family not in families and entry.family not in base.novelty.ids,
                        "duplicate opening family")
                families.add(entry.family)
            self.registry = base.registry
        self.posts = tuple(tid for tid, _, _ in openings)
        require(len(set(self.posts)) == len(self.posts) and all(len(x) == 32 for x in self.posts))
        self.wire = V1 + self.base + seq(self.posts, 8)
        self.id = H("exam-view", self.wire)
        self.entries = list(base.entries)
        for k in range(7):
            more = [entry for _, kind, entry in openings if kind == k]
            if more:
                if active:
                    self.entries[k] = _OpenedBucket(base.entries[k], more)
                else:
                    merged = sorted([*self.entries[k], *more], key=lambda e: e.family)
                    require(len(merged) <= 1048584 and all(x.family < y.family for x, y in zip(merged, merged[1:])))
                    self.entries[k] = merged
        if active:
            self.entries = tuple(self.entries)


def safety_pool_policy(raw):
    """The Pool 4 policy selector: 2 for the founding base draw, 3 for the text founding base."""
    require(raw[:3] == u16(4) + u8(0) and len(raw) >= 5, "founding pool selectors")
    policy = int.from_bytes(raw[3:5], "little")
    require(policy in (2, TEXT_POLICY), "founding pool selectors")
    return policy


def check_safety_pool(raw, suites=None):
    """Validate the founding pool envelope before traversing its typed edges."""
    policy = safety_pool_policy(raw)
    r = Reader(raw, 1048576)
    r.version(u16(4))
    require(r.uint(1) == 0 and r.uint(2) == policy, "founding pool selectors")
    require(r.count(7) == 7, "loss buckets")
    seen = set()
    total = 0
    for kind, quota in enumerate(quotas(policy)[:7]):
        require(r.uint(1) == kind, "loss bucket")
        count = r.uint(4)
        total += count
        require(bucket_size_ok(quota, count) and total <= 1 << 22, "loss bucket size")
        require(r.count(1024, 32) == (count + 1023) // 1024, "loss shard count")
        for _ in range(0, count, 1024):
            shard = r.take(32)
            require(shard not in seen, "repeated loss shard")
            seen.add(shard)
    actual_suites = r.take(32)
    require(suites is None or actual_suites == suites, "pool suites")
    require(policy != TEXT_POLICY or actual_suites == TEXT_SUITES_ID, "text pool suites")
    require(r.uint(2) == 1 and r.uint(1) == 8, "founding generator")
    r.finish()
    return actual_suites


def safety_draw_bytes(policy=2):
    """Draw 3 length: 69 header bytes, the row count and 73 bytes per stored row (112,783 or 73,071)."""
    count = stored_rows(policy)
    return 69 + len(varint(count)) + 73 * count


SAFETY_DRAW_BYTES = 112783
TEXT_DRAW_BYTES = safety_draw_bytes(TEXT_POLICY)


def check_safety_draw(raw, policy=None):
    """Check a Draw 3 of its Pool policy. Without a policy, the length selects 2 (112,783) or 3 (73,071)."""
    if policy is None:
        policy = {SAFETY_DRAW_BYTES: 2, TEXT_DRAW_BYTES: TEXT_POLICY}.get(len(raw))
    require(policy in (2, TEXT_POLICY), "founding pool policy")
    stored = stored_rows(policy)
    r = Reader(raw, safety_draw_bytes(policy))
    r.version(u16(3))
    seed, pool = r.take(32), r.take(32)
    require(r.uint(2) == 1 and r.uint(1) == 8, "draw generator")
    require(r.count(stored, 73) == stored, "stored draw rows")
    for kind, count in enumerate(quotas(policy)):
        for ordinal in range(count):
            require(r.uint(1) == kind and r.uint(4) == ordinal, "draw row order")
            r.take(64)
            start = r.uint(4)
            require(kind < 7 or start == 0, "draw offset")
    r.finish()
    return seed, pool


@dataclass(frozen=True)
class Policy1Catalog:
    """Checked stored data and the original Pool 3 pin for an isolated history."""
    id: bytes
    suites: bytes
    wire: bytes
    registry: "Registry"
    counterparts: frozenset
    entries: tuple
    novelty: Novelty
    normalized_originals: MappingProxyType
    decode: Callable
    checked_steps: MappingProxyType
    _admission: object = field(default=None, compare=False, repr=False)

    @property
    def policy(self):
        return 1

    def check_paid(self, *identities):
        require(all(identity not in self.counterparts for identity in identities),
                "stored outcome counterpart in paid material")

    @classmethod
    def from_checked(cls, pool, suites, wire, registry, counterparts, entries, novelty, normalized_originals,
                     decode, steps):
        # A reviewed copy can belong to a different family label.
        excluded = set(counterparts)
        for pin in counterparts:
            excluded.add(novelty.originals.get(pin, pin))
            excluded.update(normalized_originals.get(pin, ()))
        for bucket in entries[:17]:
            require(all(entry.family not in excluded for entry in bucket),
                    "stored outcome counterpart in paid material")
        entries = tuple(tuple(replace(entry, data=tuple(entry.data)) if isinstance(entry.data, list) else entry
                              for entry in bucket) for bucket in entries)
        originals = MappingProxyType({pin: frozenset(families) for pin, families in normalized_originals.items()})
        return cls(pool, suites, wire, registry, counterparts, entries, novelty.freeze(), originals, decode, steps)

    @classmethod
    def load_for_test(cls, pool, suites, read, decode, *, registry, counterparts):
        """Check the test pins and traverse real stored objects with their existing codecs.

        The reader supplies authenticated-storage candidates by (kind, ID).
        The counterpart pins include reviewed family, original and normalized hashes.
        """
        from .consensus import Pending
        from .outcome import _policy0_pool_fields
        from .staging import _check_catalog, authenticated

        def checked(key):
            try:
                raw = read(key)
            except KeyError as exc:
                raise Pending("missing catalog copy") from exc
            if not authenticated(key, raw):
                raise Pending("missing or mismatched catalog copy")
            return raw

        key = 30, pool
        wire = checked(key)
        _policy0_pool_fields(wire, registry)
        return _check_catalog(pool, suites, decode, lambda obj: wire if obj == key else checked(obj), registry=registry,
                              counterparts=frozenset(counterparts)).completed()

    def check_membership_successor(self, other):
        self.registry.check_successor(other.registry, rules_upgrade=False)
        require(self.counterparts == other.counterparts, "RuleData changes stored outcome exclusions")


class Exams:
    """Copy before applying a block. Keep previous versions for undo and historical queries."""
    def __init__(self, base, tokenize=None):
        self.base, self.tokenize = base, tokenize
        self.novelty = _HistoryNovelty.from_base(base.novelty)
        self.posts = _HistoryNovelty.from_base()  # A later base may retain base families, never published posts.
        self.families = FamilyHistory().extend(base.novelty)
        self.pending, self.openings, self.bases = {}, HistoryMap(), HistoryMap()
        self.period = 0

    def copy(self):
        from copy import copy
        new = copy(self)
        new.pending, new.openings, new.bases = self.pending.copy(), self.openings.copy(), self.bases.copy()
        new.novelty, new.posts = self.novelty.copy(), self.posts.copy()
        return new

    def begin(self, h, trial, base=None):
        if base is not None and base.id != self.base.id:
            self.check_base(base)
            self.families = self.families.extend(base.novelty)
            self.period += 1
            self.base = base
            self.novelty.update(base.novelty)
        if trial and h == trial.a:
            self.bases[trial.a] = self.base
            for tid, seal in self.pending.items():
                if seal.trial is None and seal.height == h - 1:
                    self.pending[tid] = replace(seal, trial=trial)
        if trial is None:
            self.pending = {tid: replace(seal, trial=None) for tid, seal in self.pending.items()}
        expired = [tid for tid, seal in self.pending.items()
                   if (seal.deadline or (seal.trial.b if seal.trial else 0)) == h]
        return sum(self.pending.pop(tid).amount for tid in expired)

    def check_base(self, base):
        require(self.posts.disjoint(base.novelty), "05 retired post")
        self.families.check(base.novelty)

    def view(self, trial):
        base = self.bases.get(trial.a)
        require(base is not None, "unknown trial")
        return View(base, self.openings.get(trial.a, ()))

    def reserve(self, tid, sender, h, action, *, rate=1000, maturity=100, minimum=1000000, trial_blocks=18):
        require(tid not in self.pending and action.base == self.base.id and action.deposit > minimum)
        length, remainder = divmod(action.deposit - minimum, rate)
        require(not remainder and 1 <= length <= 32768 and h + trial_blocks + maturity < 2**64)
        return Seal(sender, h, action.base, self.period, action.kind, action.digest, action.deposit,
                    length, maturity, rate, deadline=h+trial_blocks)

    def seal(self, tid, seal):
        require(tid not in self.pending)
        self.pending[tid] = seal

    def preflight(self, action, sender, h, trial):
        seal = self.pending.get(action.seal)
        require(trial and seal and seal.trial and seal.trial.c < h < seal.trial.s, "opening window")
        post = action.post
        require(seal.sender == sender and self.period == seal.period and seal.base == post.base == self.base.id)
        require(seal.kind == post.kind and seal.amount == post.deposit and len(action.encode()) == seal.length)
        post.check_fields()
        if isinstance(self.base, Policy1Catalog):
            self.base.check_paid(post.family, normalized_id(post.original))
        require(self.novelty.novel(post), "duplicate")
        return seal

    def complete(self, tid, action, good):
        seal = self.pending[action.seal]
        if good:
            post = action.post
            novelty, posts = self.novelty.copy(), self.posts.copy()
            change = Novelty()
            change.add(post.family, post.original, post.original, post.ids)
            for index in (novelty, posts):
                for original, family in change.originals.items():
                    index.record_original(family, original)
                index.update(change)
            a = seal.trial.a
            self.openings[a] = self.openings.get(a, ()) + ((tid, post.kind, post.derive()),)
            self.novelty, self.posts = novelty, posts
        del self.pending[action.seal]

    @property
    def escrow(self):
        return sum(s.amount for s in self.pending.values())
