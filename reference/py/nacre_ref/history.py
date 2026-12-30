"""Shared immutable history for the Python work-chain oracle."""
from collections.abc import Sequence
from dataclasses import dataclass

from .nbe import MAX_U64, Reader, V1, checked_net, require, u64

REVIEW_BLOCKS = 2016
STABLE_MAX = 4032


@dataclass(frozen=True, slots=True, eq=False)
class History(Sequence):
    value: object
    size: int
    total: int
    jumps: tuple

    @classmethod
    def from_values(cls, values):
        if isinstance(values, cls):
            return values
        first, *rest = values
        return cls(first, 1, first if isinstance(first, int) else 0, ()) + rest

    def __len__(self):
        return self.size

    def __add__(self, values):
        tail = self
        for value in values:
            links = [tail]
            while len(links[-1].jumps) >= len(links):
                links.append(links[-1].jumps[len(links)-1])
            total = tail.total + (value if isinstance(value, int) else 0)
            tail = History(value, tail.size+1, total, tuple(links))
        return tail

    def prefix(self, index):
        index = index + self.size if index < 0 else index
        if not 0 <= index < self.size:
            raise IndexError(index)
        node, distance = self, self.size-1-index
        while distance:
            bit = distance.bit_length()-1
            node = node.jumps[bit]
            distance -= 1 << bit
        return node

    def __getitem__(self, index):
        if isinstance(index, slice):
            indices = range(*index.indices(self.size))
            if indices.step != 1 or not indices:
                return tuple(self[i] for i in indices)
            node, values = self.prefix(indices[-1]), []
            for _ in indices:
                values.append(node.value)
                node = node.jumps[0] if node.jumps else None
            return tuple(reversed(values))
        return self.prefix(index).value

    def __iter__(self):
        return iter(self[:])

    def __eq__(self, other):
        return self is other or (isinstance(other, Sequence) and len(self) == len(other)
                                 and all(a == b for a, b in zip(self, other)))


@dataclass(frozen=True, slots=True)
class Release:
    net: bytes
    block: bytes
    height: int
    model: bytes

    def encode(self):
        require(len(self.block) == len(self.model) == 32, "release digest")
        return V1 + checked_net(self.net) + self.block + u64(self.height) + self.model

    @classmethod
    def decode(cls, raw):
        r = Reader(raw, 82)
        r.version()
        release = cls(checked_net(r.take(8)), r.take(32), r.uint(8), r.take(32))
        r.finish()
        return release


@dataclass(frozen=True, slots=True)
class _Eligible:
    first: Release
    last: Release
    left: object = None
    right: object = None


def _insert(node, release, bit):
    if bit == 0:
        require(node is None, "duplicate eligible height")
        return _Eligible(release, release)
    left, right = (node.left, node.right) if node is not None else (None, None)
    if release.height & bit:
        right = _insert(right, release, bit >> 1)
    else:
        left = _insert(left, release, bit >> 1)
    return _Eligible((left or right).first, (right or left).last, left, right)


def _truncate(node, height):
    if node is None or node.first.height >= height:
        return None
    if node.last.height < height:
        return node
    if node.right is None or node.right.first.height >= height:
        left, right = _truncate(node.left, height), None
    else:
        left, right = node.left, _truncate(node.right, height)
    return _Eligible((left or right).first, (right or left).last, left, right)


@dataclass(frozen=True, slots=True)
class ReleaseIndex:
    """Branch-local eligibility, with persistent roots for historical anchors."""

    latest: Release
    root: _Eligible | None

    @classmethod
    def genesis(cls, release):
        require(release.height == 0, "genesis release height")
        return cls(release, _insert(None, release, 1 << 63))

    def advance(self, release, targets=(), *, open_since=None):
        require(release.height == self.latest.height + 1 <= MAX_U64, "release height")
        root = self.root
        for height in targets:
            require(0 < height < release.height, "finding origin height")
            root = _truncate(root, height)
        if open_since is None:
            root = _insert(root, release, 1 << 63)
        else:
            require(0 < open_since <= release.height, "open episode height")
        return ReleaseIndex(release, root)

    def predecessor(self, height):
        node = self.root
        while node is not None and node.first.height <= height:
            if node.last.height <= height:
                return node.last
            right = node.right
            node = right if right is not None and right.first.height <= height else node.left
        return None

    def permits(self, release):
        height = self.latest.height
        if height < REVIEW_BLOCKS or release.height > height - REVIEW_BLOCKS:
            return False
        lower = max(0, height - STABLE_MAX)
        return self.predecessor(max(lower, release.height)) == release

    def stable_choices(self):
        """Eligible releases in the wait band, including its single older fallback."""
        height = self.latest.height
        if height < REVIEW_BLOCKS:
            return
        lower = max(0, height - STABLE_MAX)
        release = self.predecessor(height - REVIEW_BLOCKS)
        while release is not None:
            yield release
            if release.height <= lower:
                break
            release = self.predecessor(release.height - 1)

    def select(self, wait=REVIEW_BLOCKS, *, latest=False, available=None):
        require(type(wait) is int and REVIEW_BLOCKS <= wait <= STABLE_MAX, "stable wait")
        if latest:
            selected = self.latest
        elif self.latest.height < wait:
            return Unavailable("review window", wait)
        else:
            selected = self.predecessor(self.latest.height - wait)
        if selected is None:
            return Unavailable("no eligible release")
        if available is not None and not available(selected):
            return Unavailable("missing selected data", release=selected)
        return selected


@dataclass(frozen=True, slots=True)
class Unavailable:
    reason: str
    earliest: int | None = None
    release: Release | None = None


@dataclass(frozen=True, slots=True)
class RosterStatus:
    count: int = 0
    cleared: int = 0
    open_since: int | None = None

    @classmethod
    def read(cls, values):
        raw = values.get((35, bytes(32)))
        if raw is None:
            return cls()
        r = Reader(raw)
        r.version()
        count, cleared = r.uint(8), r.uint(8)
        open_since = r.option(lambda: r.uint(8))
        r.finish()
        require(cleared <= count and (open_since is not None) == (cleared < count), "roster status")
        return cls(count, cleared, open_since)


def advance_releases(index, release, before, after):
    """Derive eligibility from newly authenticated associations and settled status."""
    status = RosterStatus.read(after)
    additions = []
    # Space 36 is permanent: a ledger keeps it with the other facts, apart
    # from its live leaves.
    for (space, key), raw in after.items():
        if space == 36 and (space, key) not in before:
            r = Reader(raw)
            r.version()
            require(r.uint(8) == release.height, "association height")
            r.take(64)
            additions.append(r.uint(8))
    require(len(additions) <= 1, "findings per height")
    return index.advance(release, additions, open_since=status.open_since)


def recover_model(release, profile, read):
    """Reconstruct one release from authenticated manifest and chunk copies."""
    from .consensus import Pending
    from .model import Model
    from .nbe import H
    from .staging import authenticated

    raw = read((17, release.model))
    if raw is None or H("manifest", raw) != release.model:
        raise Pending("missing or mismatched historical manifest")
    require(len(raw) == profile.bounds[3], "historical manifest length")
    actual, lengths = Model.inventory(raw, profile.format, profile.tag, manifest_selector=profile.manifest_selector)
    require(actual.configs == profile.configs and actual.h == profile.h
            and sum(lengths.values()) <= 4 * profile.bounds[0], "historical manifest layout")
    chunks = {}
    for digest, expected in sorted(lengths.items()):
        record = read((16, digest))
        if not authenticated((16, digest), record):
            raise Pending("missing or mismatched historical chunk")
        r = Reader(record, 262149)
        r.version()
        chunk = r.blob(262144)
        r.finish()
        require(len(chunk) == expected, "historical chunk length")
        chunks[digest] = chunk
    model = Model.restore(actual, raw, chunks)
    require(model.id == release.model, "historical model identity")
    return model


def retain_service_releases(indices):
    """Keep contiguous recent history and each anchor's single older fallback."""
    indices = tuple(indices)
    require(1 <= len(indices) <= 17, "service anchors")
    tip = indices[-1].latest.height
    require(tuple(index.latest.height for index in indices)
            == tuple(range(tip - len(indices) + 1, tip + 1)), "service anchor order")
    first = max(0, indices[0].latest.height - STABLE_MAX)
    fallbacks = set()
    for index in indices:
        if index.latest.height >= STABLE_MAX:
            release = index.predecessor(index.latest.height - STABLE_MAX)
            if release is not None and release.height < first:
                fallbacks.add(release)
    return range(first, tip + 1), frozenset(fallbacks)


@dataclass(frozen=True, slots=True)
class LandingFact:
    commit: bytes
    before: bytes
    after: bytes
    before_profile: object
    after_profile: object
    draw: bytes
    ordinal: int


@dataclass(frozen=True, slots=True)
class CheckedPair:
    target: object
    fact: LandingFact


def authenticate_landing(view, target, payload):
    """Authenticate the small origin witness without requesting model bodies."""
    from .consensus import Pending, V8
    from .nbe import H, read_list_proof, u16
    from .replay import SafetyItem

    require(0 < target.height <= view.height and target.genesis == view.ids[0], "landing ancestry")
    require(view.ids[target.height] == target.block, "orphan landing")
    origin = view.ancestor(target.height)
    if origin.header is None:
        raise Pending("missing landing header")
    require(origin.column.version == 8 and origin.header._version == V8 and target.net == origin.net
            and target.rules == origin.rules, "landing origin rules")
    require(0 <= target.position < len(origin.landings), "landing position")
    fact = origin.landings[target.position]
    require((fact.commit, fact.draw, fact.before, fact.after) == (target.commit, target.draw, target.before, target.after),
            "landing endpoints")
    accepted = origin.book.values.get((22, target.commit))
    require(accepted is not None and accepted[:18] == u16(2) + u64(target.height) + u64(target.position),
            "landing fact")
    r = Reader(payload, 2304)
    r.version()
    raw = r.blob(128)
    require(len(raw) == 39, "landing loss row width")
    row_reader = Reader(raw, 39)
    row = SafetyItem.read(row_reader, target.position + 1, 0)
    row_reader.finish()
    require(row.kind == 0 and row.ordinal == fact.ordinal and raw == row.encode(), "landing loss row")
    digest = H("exam-result", u16(4) + fact.draw + fact.before + fact.after + raw)
    rows = origin.header.draw_rows
    count = rows * len(origin.landings)
    require(origin.header.item_count == count, "landing row count")
    read_list_proof(r, digest, origin.header.item_root, target.position * rows, count, count)
    r.finish()
    return CheckedPair(target, fact)


def stage_pair(pair, read, *, fallback=None):
    """Stage only the authenticated intermediate pair and an optional checked fallback."""
    target, fact = pair.target, pair.fact
    before = Release(target.net, target.block, target.height, fact.before)
    after = Release(target.net, target.block, target.height, fact.after)
    models = (recover_model(before, fact.before_profile, read), recover_model(after, fact.after_profile, read))
    if fallback is None:
        return models
    view, release = fallback
    require(view.release_index.permits(release), "fallback eligibility")
    origin = view.ancestor(release.height)
    require((origin.net, origin.id, origin.model.id) == (release.net, release.block, release.model), "fallback ancestry")
    return (*models, recover_model(release, origin.model.profile, read))
