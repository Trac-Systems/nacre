"""06 work chain, trials, admission and signed opening checks."""
from dataclasses import dataclass, field, replace
import threading
from typing import ClassVar
from .catalog import rows as draw_rows
from .crypto import V6, verify
from .ledger_leaf import SAFETY_SESSION_ACTIONS
from .nbe import H, MAX_U64, MAX_U128, NONE, Reader, V1, V2, Z, blob, checked_net, i64, root, option, require, seq, u8, u16, u32, u64, u128
from .parameters import HISTORICAL_WORK_FIELDS, PUZZLE, WORK_FIELDS, inventory
from .scorer import Work

NET = b"NT1\0" + u32(0)
PROFILE_TEST_NET = u32(4) + u32(0)
TIME = 1_800_000_000_000
TRIAL, REGISTER, EXAM_DELAY, K = 18, 2, 2, 2
_SETTINGS = inventory()
WORK_PARAMETERS = {key: _SETTINGS[6, key][0] for key in WORK_FIELDS}
MILLIS, DRIFT = WORK_PARAMETERS["BlockMillis"], WORK_PARAMETERS["BlockDrift"]
BUDGET = _SETTINGS[6, "ScoreUnit"][0]
WORK_EPOCH, WORK_LAG = 2048, 64
WORK_SCALE = 2**56
V7 = u16(7)
V8 = u16(8)
HEADER_CORE_BYTES = 574
HEADER_BYTES = 591
BONDED_HEADER_BYTES = 3997
MIN_BODY_BYTES = 7
SAFETY_BODY_BYTES = 9
SAFETY_ROWS = draw_rows(2)
TEXT_ROWS = draw_rows(3)
FOUNDING_ROWS = (SAFETY_ROWS, TEXT_ROWS)
SAFETY_PAIR_BYTES = 84672


def _isolated_net(net):
    require(int.from_bytes(checked_net(net)[:4], "little") >= 4
            and net[:4] != NET[:4], "isolated test network")


def rule_values(settings, owner, *names):
    table = settings or _SETTINGS
    return tuple(table[owner, name][0] for name in names)


def puzzle_values(settings):
    if settings is None:
        return PUZZLE
    fields = WORK_FIELDS if (6, "WorkMemory") in settings else HISTORICAL_WORK_FIELDS
    return {name: settings[6, name][0] for name in (*PUZZLE, *fields, "StructureBits")}


@dataclass(frozen=True)
class Rejection:
    height: int
    parent: bytes
    proposal: bytes
    digest: bytes


def fork_digest(net, height, proposal, used):
    require(len(proposal) == 32, "split proposal")
    prefix = V1 + net + u64(height) + proposal
    for counter in range(1 << 32):
        digest = H("fork-id", prefix + u32(counter))
        if digest[:4] not in used:
            return digest
    raise ValueError("fork ID exhaustion")


def check_splits(choices, ids, net, *, genesis_net=NET):
    """Bind the entire choice, including the shared pre-split prefix."""
    prior, current, expected, used = 0, genesis_net, genesis_net, {genesis_net[4:]}
    for c in choices:
        require(prior < c.height and len(c.parent) == 32, "split order")
        require(c.digest == fork_digest(current, c.height, c.proposal, used), "split digest")
        used.add(c.digest[:4])
        prior, current = c.height, current[:4]+c.digest[:4]
        if len(ids) >= c.height:
            require(ids[c.height-1] == c.parent, "split ancestry")
        if len(ids) > c.height:
            expected = current
    require(net == expected, "wrong-branch")


@dataclass(frozen=True)
class Transition:
    """10 §4 activation result before ordinary edits. Superseded is receipt-only."""
    proposal: bytes
    artifact: bytes | None
    outcome: int
    rules: bytes
    model: bytes
    minimum: int

    def encode(self):
        require(all(len(h) == 32 for h in (self.proposal, self.rules, self.model)))
        require(self.artifact is None or len(self.artifact) == 32)
        require(self.outcome in (0, 1, 3), "activation outcome")
        return (u16(2) + self.proposal + option(self.artifact) + u8(self.outcome)
                + self.rules + self.model + u128(self.minimum))

    @classmethod
    def decode(cls, data):
        r = Reader(data, 148)
        require(r.uint(2) == 2, "transition version")
        result = cls(r.take(32), r.option(lambda: r.take(32)), r.uint(1),
                     r.take(32), r.take(32), r.uint(16))
        r.finish()
        require(result.encode() == data)
        return result


def transition_field(activation):
    """06 BlockBody carries just the optional digest of the scheduled result."""
    return option(H("transition", activation.encode()) if activation is not None else None)


@dataclass(frozen=True)
class Bounty:
    """06 admission view of an open 08 bounty under compatible rules."""
    id: bytes
    open_until: int
    test_cost_units: int
    tags: tuple = ()

    def check_open(self, bounty, height):
        require(bounty == self.id and len(self.id) == 32, "bounty ID")
        require(height <= self.open_until and len(self.tags) < 2, "bounty closed or full")

    def accept(self, height, position, winner, before, after, rules, budget=BUDGET):
        """Use the accepted prefix, including any earlier tags at this height."""
        self.check_open(winner["bounty"], height)
        if self.tags:
            prior = Reader(self.tags[-1][0])
            require((prior.uint(8), prior.uint(8)) < (height, position), "tag order")
        cost = Work(before).bounty_reserve() + Work(after).bounty_reserve()
        require(cost + sum(work for _, work in self.tags) <= self.test_cost_units,
                "bounty work")
        require(0 <= position < 2**64 and all(len(h) == 32 for h in (winner["id"], winner["author"], rules)))
        tag = u64(height) + u64(position) + winner["id"] + winner["author"] + before.id + after.id + rules
        return replace(self, tags=self.tags + ((tag, cost),))


def checkpoint_action(origin, tip, finalized, *, proved_error=False, replacement=False, settings=None):
    """One origin under the initial profile. A replacement must already have won fork choice."""
    require(0 < origin <= tip < 1 << 64 and 0 <= finalized <= tip)
    if proved_error or replacement:
        return "finality-conflict" if origin <= finalized else "rollback"
    if origin <= finalized:
        return "finalized"
    depth, = rule_values(settings, 6, "Finality")
    return "finalize" if origin == finalized + 1 and tip - origin >= depth else "open"


@dataclass(frozen=True)
class Trial:
    j: int
    a: int
    c: int
    s: int
    f: int
    b: int


def window(reset, height, settings=None):
    require(0 <= reset < height < 2**64)
    length, register, delay = rule_values(settings, 6, "TrialBlocks", "RegisterBlocks", "K")
    exam_delay, = rule_values(settings, 5, "ExamDelay")
    j = (height - reset - 1) // length
    a = reset + 1 + j * length
    c = a + register - 1
    s = c + 1 + exam_delay
    b = a + length - 1
    require(s + delay < b < 2**64)
    return Trial(j, a, c, s, s + delay + 1, b)


def median(values, i, width=11):
    require(0 <= i < len(values) and width > 0 and width % 2 == 1)
    tail = sorted(values[max(0, i + 1 - width):i + 1])
    return tail[len(tail) // 2]


def target(heights, previous, j, settings=None):
    """heights = [0, L[1], ..., L[I]]. Only accepted demands update Q."""
    settings = settings or _SETTINGS
    floor, high, initial, window, width, goal = (settings[6, name][0] for name in
        ("Floor", "TargetMax", "InitialTarget", "Window", "Median", "ImprovementBlocks"))
    require(heights and heights[0] == 0 and 0 <= j < 2**64 and floor <= previous <= high)
    require(all(a < b < 2**64 for a, b in zip(heights, heights[1:])), "success history")
    i = len(heights) - 1
    t = previous if i else initial
    if i >= window + width:
        goal *= window
        span = median(heights, i, width) - median(heights, i - window, width)
        adjusted = previous * goal // min(2 * goal, span)
        t = max(floor, previous - previous // 8, adjusted)
    return max(floor, t >> min(j, 63))


def delay(s, block_id, net=NET, puzzle=PUZZLE):
    require(len(block_id) == 32)
    domain = V1 + checked_net(net) + u64(s)
    start = domain + block_id
    x = H("draw-input", start)
    ends = []
    for _ in range(puzzle["Segments"]):
        for _ in range(puzzle["Steps"]):
            x = H("draw-step", V1 + x)
        ends.append(x)
    return start, ends, domain + x


def _filtered_time(times, height, interval):
    latest = times[-1]
    if height == 0:
        return latest
    previous = times[-2] + interval
    older = previous if height == 1 else times[-3] + 2 * interval
    middle = sorted((latest, previous, older))[1]
    return min(middle + interval // 2, max(middle - interval // 2, latest))


def _near(numerator, denominator):
    return (numerator + denominator // 2) // denominator


def _work_factor(x, denominator):
    factor = _near(WORK_SCALE * (denominator + x), denominator - x)
    for _ in range(16):
        factor = _near(factor * factor, WORK_SCALE)
    return factor


def _adjust_work(last, elapsed, settings):
    interval, drift = settings["BlockMillis"], settings["BlockDrift"]
    step = min(drift, max(-drift, elapsed))
    x = interval - step
    denominator = 2**17 * settings["WorkMemory"] * interval
    require(denominator > abs(x), "work interval")
    # Python integers preserve signed differences and full-width products exactly.
    adjusted = _near(last * _work_factor(x, denominator), WORK_SCALE)
    if adjusted == last and 2 * last * abs(x) > max(step, 0):
        adjusted += 1 if x > 0 else -1
    return min(settings["WorkMax"], max(settings["WorkMin"], adjusted))


def _historical_difficulty(times, parent_height, last, settings):
    window, width = settings["WorkWindow"], settings["Median"]
    require(window >= width > 0 and settings["BlockMillis"] > 0, "work interval")
    if parent_height < 2 * window or parent_height % window:
        return last
    if len(times) < window + width:
        raise Pending("missing work timestamps")
    p = len(times) - 1
    goal = window * settings["BlockMillis"]
    span = median(times, p, width) - median(times, p - window, width)
    scaled = last * goal // min(2 * goal, max(goal // 2, span))
    return min(settings["WorkMax"], max(settings["WorkMin"], scaled))


def difficulty(times, last, puzzle=PUZZLE, *, parent_height=None):
    """Compute child work from the full parent history or an authenticated tail."""
    p = len(times) - 1 if parent_height is None else parent_height
    if not times:
        raise Pending("missing work timestamps")
    require(0 < len(times) <= p + 1, "work history height")
    settings = WORK_PARAMETERS | (puzzle or {})
    low, initial, high = (settings[name] for name in ("WorkMin", "InitialWork", "WorkMax"))
    require(1 <= low <= initial <= high <= 2**63, "work bounds")
    if p == 0:
        return initial
    require(low <= last <= high, "parent work bounds")
    if "WorkWindow" in settings:
        return _historical_difficulty(times, p, last, settings)
    if len(times) < min(p + 1, 4):
        raise Pending("missing work timestamps")
    tail = times[-4:]
    interval = settings["BlockMillis"]
    elapsed = _filtered_time(tail, p, interval) - _filtered_time(tail[:-1], p - 1, interval)
    return _adjust_work(last, elapsed, settings)


def work_key_height(height):
    require(0 < height < 2**64, "work height")
    boundary = ((height - 1) // WORK_EPOCH) * WORK_EPOCH
    return max(0, boundary - WORK_LAG)


def _branch_id(ids, height):
    try:
        key = ids[height]
    except (IndexError, KeyError) as error:
        raise Pending("missing work ancestry") from error
    if key is None:
        raise Pending("missing work ancestry")
    require(isinstance(key, bytes) and len(key) == 32, "work ancestor ID")
    return key


def work_key(ids, height):
    """Use the candidate's parent branch, including the genesis ID at index zero."""
    return _branch_id(ids, work_key_height(height))


_WORK_VMS = threading.local()


def _randomx_work_hash(key, header):
    """Pinned RandomX v2 light interpreter (crate nacre-randomx, 06 Work definition).

    A light VM is bound to its creating thread and holds a 256 MiB cache, so each
    thread keeps at most two keys warm: the current and the next work epoch.
    An engine failure raises RandomXError and gives no verdict.
    """
    from . import randomx
    vms = getattr(_WORK_VMS, "vms", None)
    if vms is None:
        vms = _WORK_VMS.vms = {}
    vm = vms.pop(key, None)
    if vm is None:
        while len(vms) >= 2:
            vms.pop(next(iter(vms))).close()
        vm = randomx.LightVm(key)
    vms[key] = vm
    return vm.hash(header)


def work_hash(key: bytes, header: bytes) -> bytes:
    require(isinstance(key, bytes) and len(key) == 32 and isinstance(header, bytes), "work input")
    result = _randomx_work_hash(key, header)
    require(isinstance(result, bytes) and len(result) == 32, "work hash output")
    return result


def solves(digest, work):
    """Threshold test on the 32-byte work-function result."""
    require(len(digest) == 32 and 1 <= work <= 2**63)
    return int.from_bytes(digest[:8], "little") < (1 << 64) // work


@dataclass(frozen=True)
class Header:
    net: bytes
    genesis: bytes
    height: int
    parent: bytes
    time_ms: int
    work: int
    producer: bytes
    rules: bytes
    parameters: bytes
    pool: bytes
    guards: bytes
    model: bytes
    state: bytes
    tx_count: int
    tx_root: bytes
    witness_root: bytes
    receipt_root: bytes
    item_count: int
    item_root: bytes
    gain: int
    last_target: int
    improvements: int
    body_id: bytes
    bond: int
    package_bytes: int = 7
    part_root: bytes = root((V6 + bytes(5),))
    score_auth: object = None
    nonce: int = 0
    _version: ClassVar[bytes] = V6

    @property
    def core(self):
        ids = (self.producer, self.rules, self.parameters, self.pool, self.guards, self.model, self.state)
        require(all(len(x) == 32 for x in (*ids, self.genesis, self.parent, self.tx_root, self.witness_root,
                                            self.receipt_root, self.item_root, self.body_id, self.part_root)))
        require(self._version in (V6, V7, V8), "header version")
        require(0 <= self.tx_count <= _SETTINGS[6, "BlockTx"][2] and self.package_bytes > 0)
        if self._version == V6:
            require(self.item_count % 1544 == 0)
        elif self._version == V7:
            _isolated_net(self.net)
        else:
            rows = getattr(self, "draw_rows", SAFETY_ROWS)
            allowed = FOUNDING_ROWS if rows is None else (rows,)
            require(any(width in FOUNDING_ROWS and self.item_count % width == 0 for width in allowed), "item count")
        return (self._version + checked_net(self.net) + self.genesis + u64(self.height) + self.parent
                + u64(self.time_ms) + u64(self.work) + b"".join(ids) + u32(self.tx_count)
                + self.tx_root + self.witness_root + self.receipt_root + u64(self.item_count)
                + self.item_root + u64(self.gain) + u64(self.last_target) + u64(self.improvements)
                + self.body_id + u64(self.package_bytes) + self.part_root + u128(self.bond))

    def encode(self):
        require(bool(self.bond) == (self.score_auth is not None)
                and (self.item_count or not self.bond), "attestation")
        core = self.core
        raw = core + option(self.score_auth.encode() if self.score_auth else None) + u128(self.nonce)
        if self._version in (V7, V8):
            require(len(core) == HEADER_CORE_BYTES, "header core length")
            require(len(raw) == (BONDED_HEADER_BYTES if self.bond else HEADER_BYTES), "header length")
        require(len(raw) <= _SETTINGS[6, "HeaderBytes"][2])
        return raw

    @property
    def id(self):
        return H("block-header", self.encode())

    @classmethod
    def read(cls, r, *, filing=False):
        require(cls._version == V6, "header version")
        return cls._read(r, filing=filing)

    @classmethod
    def _read(cls, r, *, filing=False, **context):
        from .grants import MiningProof

        start = r.pos
        r.version(cls._version)
        out = cls(r.take(8), r.take(32), r.uint(8), r.take(32), r.uint(8), r.uint(8),
                  *(r.take(32) for _ in range(7)), r.uint(4), r.take(32), r.take(32), r.take(32),
                  r.uint(8), r.take(32), r.uint(8), r.uint(8), r.uint(8), r.take(32),
                  *cls._package_and_bond(r), r.option(lambda: MiningProof.read(r)), r.uint(16), **context)
        require(out.encode() == r.data[start:r.pos])
        out.check_empty_roots(receipts=not filing)
        return out

    @staticmethod
    def _package_and_bond(r):
        size, parts, bond = r.uint(8), r.take(32), r.uint(16)
        return bond, size, parts

    def check_empty_roots(self, *, receipts=True):
        """08 §6.5 excludes receipts from a filing's sibling predicates; ordinary blocks check all three."""
        empty = root(())
        require(self.item_count or self.item_root == empty, "empty item root")
        roots = (self.tx_root, self.witness_root) + ((self.receipt_root,) if receipts else ())
        require(self.tx_count or roots == (empty,)*len(roots), "empty transaction roots")

    @classmethod
    def decode(cls, raw, settings=None, *, filing=False, **context):
        cap, = rule_values(settings, 6, "HeaderBytes")
        r = Reader(raw, cap)
        h = cls.read(r, filing=filing, **context)
        r.finish()
        return h

    def mine(self, key=None, *, grant=None, ids=None, proof=None):
        from .grants import MiningProof

        if ids is None:
            # A first-epoch template already contains its entire work key.
            # Later templates must be supplied with the checked parent history.
            ids = (self.genesis,)
        cache_key = work_key(ids, self.height)
        auth = proof
        if self.bond and auth is None:
            require(key is not None and grant is not None and len(grant) == 32, "mining signer")
            auth = MiningProof(grant, key.witness(self.net, "score-attest", self.core + grant))
        template = replace(self, score_auth=auth)
        prefix = template.encode()[:-16]
        require(1 <= self.work <= 2**63, "block work")
        for nonce in range(2**128):
            if solves(work_hash(cache_key, prefix + u128(nonce)), self.work):
                return replace(template, nonce=nonce)
        raise ValueError("nonce space exhausted")

    def check_ancestry_rules(self, prior_settings, settings, commitments):
        require((self.rules, self.parameters, self.pool, self.guards) == commitments, "ancestry rules")
        length = len(self.encode())
        for table in (prior_settings, settings):
            size, count = rule_values(table, 6, "HeaderBytes", "BlockTx")
            require(length <= size and self.tx_count <= count, "ancestry header limits")

    def check_work(self, ids, times, previous, net=NET, puzzle=PUZZLE, *, filing=False):
        self.check_empty_roots(receipts=not filing)
        require(len(times) <= self.height and self.height > 0)
        if len(ids) < self.height:
            raise Pending("missing work ancestry")
        require(len(ids) == self.height and self.net == net and self.genesis == _branch_id(ids, 0)
                and self.parent == _branch_id(ids, self.height - 1), "wrong-branch")
        settings = WORK_PARAMETERS | (puzzle or {})
        if len(times) < min(self.height, settings["Median"]):
            raise Pending("missing work timestamps")
        prior = median(times, len(times) - 1, settings["Median"])
        require(prior < self.time_ms <= prior + settings["BlockDrift"], "block time")
        require(self.work == difficulty(times, previous, puzzle, parent_height=self.height - 1), "block work")
        require(solves(work_hash(work_key(ids, self.height), self.encode()), self.work), "block work")



def read_reveal(r, rules=None, *, policy=0):
    from .admission import AdmissionRules, Reveal

    start = r.pos
    wire = Reveal.read(r, rules or AdmissionRules(), policy=policy)
    return dict(raw=r.data[start:r.pos], domain=wire.core[:58], commit=wire.commit, author=wire.author,
                draw=wire.draw, salt=wire.salt, payload=wire.payload, length=wire.length,
                signals=wire.signals, core=wire.core, auth=blob(wire.auth))


@dataclass(frozen=True)
class Accepted:
    opening: bytes
    quality: int
    credit: int
    gain: int
    after: bytes
    payload_length: int | None = field(default=None, compare=False, repr=False)

    def encode(self):
        require(len(self.after) == 32)
        return self.opening + i64(self.quality) + u64(self.credit) + u64(self.gain) + self.after

    @classmethod
    def read(cls, r, admission_rules=None, *, policy=0):
        opening = read_reveal(r, admission_rules, policy=policy)
        return cls(opening["raw"], int.from_bytes(r.take(8), "little", signed=True),
                   r.uint(8), r.uint(8), r.take(32), opening["length"])


@dataclass(frozen=True)
class Improvement:
    anchor: bytes
    start: int
    trial: int
    draw_height: int
    draw_block: bytes
    seed: bytes
    view: bytes
    draw: bytes
    ends: tuple
    registration_root: bytes
    edits: tuple

    def encode(self):
        require(self.edits and all(len(x) == 32 for x in (self.anchor, self.draw_block, self.seed,
                self.view, self.draw, *self.ends, self.registration_root)))
        return (self.anchor + u64(self.start) + u64(self.trial) + u64(self.draw_height) + self.draw_block
                + self.seed + self.view + self.draw + V1 + seq(self.ends, 1024) + self.registration_root
                + seq((edit.encode() for edit in self.edits), (1 << 64) - 1))

    @classmethod
    def read(cls, r, segments, slots, admission_rules=None, *, policy=0):
        prefix = (r.take(32), r.uint(8), r.uint(8), r.uint(8), *(r.take(32) for _ in range(4)))
        r.version()
        require(r.count(1024, 32) == segments, "delay length")
        ends = tuple(r.take(32) for _ in range(segments))
        registration = r.take(32)
        edits = tuple(r.items(lambda: Accepted.read(r, admission_rules, policy=policy), slots, 287))
        require(edits, "empty improvement")
        return cls(*prefix, ends, registration, edits)


@dataclass(frozen=True)
class Body:
    registrations: tuple = ()
    transactions: tuple = ()
    transition: bytes | None = None
    improvement: Improvement | None = None
    items: tuple = ()
    parsed_registrations: tuple = field(default=(), compare=False, repr=False)

    def encode(self):
        return (V6 + seq(self.registrations, (1 << 64) - 1)
               + seq(self.transactions, _SETTINGS[6, "BlockTx"][2]) + option(self.transition)
               + option(self.improvement.encode() if self.improvement else None)
               + seq((i.encode() for i in self.items), (1 << 64) - 1))

    @property
    def id(self):
        return H("block-body", self.encode())

    @classmethod
    def decode(cls, raw, *, migration=False, segments=PUZZLE["Segments"], contexts=None, height=None,
               body_limit=68157440, landing_limit=None, slots=1, settings=None, admission_rules=None,
               header=None, landing_payload_limit=None, landing_package_limit=None, prefix=False,
               sibling=False):
        """With prefix, stop after the fields that fix the package split.

        With sibling, frame rows only as 08 §6.5 step 1 does."""
        from .admission import AdmissionRules, Commitment, read_registration_list
        from .capacity import Capacity, edit_limits
        from .transactions import ExamLimits, read_signed
        from .verification import ItemResult, PAIR_BYTES, ROWS
        r = Reader(raw, body_limit)
        r.version(V6)
        admission_rules = admission_rules or AdmissionRules()
        parsed = ()
        if contexts is None:
            def read_registration():
                record = Commitment.read(r, lambda _: (edit_limits(Capacity()), 0), admission_rules)
                return record.encode(admission_rules.authority_bytes)
            regs = tuple(r.items(read_registration, 8, 244, ordered_set=True))
        else:
            parsed = read_registration_list(r, contexts, height, rules=admission_rules)
            regs = tuple(record.encode(admission_rules.authority_bytes) for record in parsed)

        limits = ExamLimits(settings=settings)

        def signed():
            i = r.pos
            read_signed(r, limits)
            return r.data[i:r.pos]

        tx_count = r.count(rule_values(settings, 6, "BlockTx")[0])
        if header is not None:
            require(tx_count == header.tx_count, "transaction count")
        txs = tuple(signed() for _ in range(tx_count))
        transition = r.option(lambda: r.take(32))

        def read_improvement():
            require(slots > 0, "no due trial")
            require(landing_limit is None or len(raw) <= landing_limit, "body bytes")
            return Improvement.read(r, segments, slots, admission_rules)

        improvement = r.option(read_improvement)
        require(transition is None or not (improvement or regs), "activation")
        require(prefix or not migration or transition is not None)
        detached = sum(edit.payload_length for edit in improvement.edits) if improvement else 0
        if improvement and landing_payload_limit is not None:
            require(detached <= landing_payload_limit and len(raw) + detached <= landing_package_limit,
                    "block bytes")
        if prefix:
            require(header is not None and header.package_bytes == len(raw) + detached, "availability length")
            return cls(regs, txs, transition, improvement, (), parsed)
        regular = len(improvement.edits) if improvement else 0
        n = regular + int(migration)
        total = item_total(ROWS, regular, int(migration))
        if header is not None:
            require(header.item_count == total, "item count")
            require(header.package_bytes == len(raw) + detached, "availability length")
        require(r.count(ROWS * slots, 33) == total, "item count")
        require(len(r.data) - r.pos <= PAIR_BYTES * n, "item length")
        items = []
        for pair in range(n):
            comparison = pair + 1 if improvement else 0
            start = r.pos
            for position in range(ROWS):
                item = ItemResult.read(r, check_shape=True, sibling=sibling)
                require(item.comparison == comparison and item.position == position, "item order")
                items.append(item)
            require(r.pos - start <= PAIR_BYTES, "item pair length")
        r.finish()
        return cls(regs, txs, transition, improvement, tuple(items), parsed)


class Pending(Exception):
    """Missing dependencies give no weight. Supplying the bytes permits a fresh check."""


@dataclass(frozen=True)
class TestHeader(Header):
    """Version-7 header shape for an isolated framing fixture."""

    _version: ClassVar[bytes] = V7


@dataclass(frozen=True)
class SafetyHeader(Header):
    _version: ClassVar[bytes] = V8
    package_bytes: int = SAFETY_BODY_BYTES
    part_root: bytes = root((V8 + bytes(7),))
    # Not encoded: the installed Pool policy fixes the rows of one comparison, 1552 or 1008 under policy 3.
    draw_rows: int | None = field(default=SAFETY_ROWS, compare=False, repr=False)

    @property
    def core(self):
        require(self.package_bytes >= SAFETY_BODY_BYTES and (self.item_count or self.gain == 0),
                "founding header shape")
        return super().core

    @classmethod
    def read(cls, r, *, filing=False, rows=SAFETY_ROWS):
        return cls._read(r, filing=filing, draw_rows=rows)


@dataclass(frozen=True)
class CoveragePage:
    model: bytes
    start: int
    manifest_bytes: int
    chunk_count: int
    chunk_bytes: int

    @property
    def supplement_bytes(self):
        total = self.manifest_bytes + self.chunk_bytes
        require(0 < self.manifest_bytes <= total <= MAX_U64
                and 0 <= self.chunk_count <= self.chunk_bytes // 7
                and bool(self.chunk_count) == bool(self.chunk_bytes), "coverage supplement")
        return total

    def encode(self):
        require(len(self.model) == 32 and self.supplement_bytes > 0, "coverage page")
        return self.model + u64(self.start) + u64(self.manifest_bytes) + u64(self.chunk_count) + u64(self.chunk_bytes)

    @classmethod
    def read(cls, r):
        page = cls(r.take(32), r.uint(8), r.uint(8), r.uint(8), r.uint(8))
        require(page.supplement_bytes > 0, "coverage page")
        return page


@dataclass(frozen=True)
class SafetyBody(Body):
    repair: Improvement | None = None
    coverage: CoveragePage | None = None
    draw_rows: int = field(default=SAFETY_ROWS, compare=False, repr=False)  # 1552, or 1008 under Pool policy 3

    @property
    def landing(self):
        return self.improvement or self.repair

    def _check_shape(self, *, migration=False):
        require(sum(value is not None for value in (self.transition, self.improvement, self.repair)) <= 1,
                "block alternatives")
        require(self.transition is None or not (self.registrations or self.coverage), "scheduled block shape")
        require(not migration or self.transition is not None, "scheduled measurement")
        require(self.repair is None or len(self.repair.edits) == 1, "repair length")

    def encode(self):
        self._check_shape()
        require(all(raw[:2] == V8 for raw in self.registrations)
                and all(raw[:4] == u16(3) * 2 for raw in self.transactions), "founding record version")
        rows = self.draw_rows
        require(rows in FOUNDING_ROWS, "draw rows")
        if self.landing:
            require(all(edit.opening[:2] == V8 for edit in self.landing.edits)
                    and len(self.items) == len(self.landing.edits) * rows, "landing framing")
        else:
            require(not self.items or (self.transition is not None and len(self.items) == rows),
                    "measurement framing")
        return (V8 + seq(self.registrations, MAX_U64) + seq(self.transactions, 65536) + option(self.transition)
                + option(self.improvement.encode() if self.improvement else None)
                + option(self.repair.encode() if self.repair else None)
                + seq((item.encode() for item in self.items), MAX_U64)
                + option(self.coverage.encode() if self.coverage else None))

    @classmethod
    def decode(cls, raw, *, migration=False, contexts=None, height=None, settings=None, admission_rules=None,
               slots=0, segments=PUZZLE["Segments"], header=None, body_limit=68157440, read_item=None,
               rows=SAFETY_ROWS):
        from .admission import AdmissionRules, read_registration_list
        from .exam import safety_pair_bytes
        from .transactions import ExamLimits, read_signed

        minimum, maximum = safety_pair_bytes(rows)
        r = Reader(raw, body_limit)
        r.version(V8)
        admission_rules = admission_rules or AdmissionRules()
        registrations = ()
        if r.data[r.pos:r.pos+1] == b"\0":
            r.count(0)
        else:
            from .crypto import training_version

            probe = Reader(r.data[r.pos:r.pos+12])
            require(probe.varint() > 0 and probe.take(2) == V8, "commitment version")
            try:
                training_version(2)
            except ValueError as error:
                raise Pending("founding commitment codec") from error
            registrations = read_registration_list(r, contexts or {}, height, rules=admission_rules)
        regs = tuple(record.encode(admission_rules.authority_bytes) for record in registrations)
        require(all(reg[:2] == V8 for reg in regs), "commitment version")
        tx_count = r.count(min(65536, rule_values(settings, 6, "BlockTx")[0]))
        if header is not None:
            require(tx_count == header.tx_count, "transaction count")
        txs = []
        if tx_count:
            require(r.data[r.pos:r.pos + 4] == u16(3)*2, "transaction version")
            try:
                limits = ExamLimits(settings=settings, policy=2)
            except ValueError as error:
                raise Pending("founding transaction codec") from error
            for _ in range(tx_count):
                start = r.pos
                read_signed(r, limits)
                wire = r.range_bytes(start, r.pos)
                require(wire[:4] == u16(3)*2, "transaction version")
                txs.append(wire)
        transition = r.option(lambda: r.take(32))

        def landing(count):
            require(transition is None and 0 < count <= slots, "no due trial")
            return Improvement.read(r, segments, count, admission_rules, policy=2)

        improvement = r.option(lambda: landing(slots))
        repair = r.option(lambda: landing(1))
        require(rows in FOUNDING_ROWS, "draw rows")
        body = cls(regs, tuple(txs), transition, improvement, (), registrations, repair, draw_rows=rows)
        body._check_shape(migration=migration)
        regular = len(body.landing.edits) if body.landing else 0
        total = item_total(rows, regular, int(migration))
        if header is not None:
            require(header.item_count == total, "item count")
        require(r.count(total, 31) == total, "item count")
        if total and read_item is None:
            raise Pending("missing safety row codec")
        items = []
        for comparison in range(0 if migration else 1, regular + 1):
            start = r.pos
            for position in range(rows):
                item = read_item(r, comparison, position, rows=rows)
                require(item.comparison == comparison and item.position == position, "item order")
                items.append(item)
            require(minimum <= r.pos - start <= maximum, "item pair length")
        coverage = r.option(lambda: CoveragePage.read(r))
        r.finish()
        body = replace(body, items=tuple(items), coverage=coverage)
        body._check_shape(migration=migration)
        if header is not None:
            detached = sum(edit.payload_length for edit in body.landing.edits) if body.landing else 0
            extra = coverage.supplement_bytes if coverage else 0
            require(header.package_bytes == len(raw) + detached + extra, "availability length")
        return body


@dataclass(frozen=True)
class TestBlockPins:
    """Selected v7 pins for an isolated framing history.

    Resolve these from the history before decoding. A successful framing check
    does not establish that a Rules proposal or a comparison was approved.
    """

    net: bytes
    genesis: bytes
    rules: bytes
    parameters: bytes
    pool: bytes
    guards: bytes
    header_limit: int
    tx_limit: int
    codec: ClassVar[type] = TestHeader
    minimum_body: ClassVar[int] = MIN_BODY_BYTES

    def __post_init__(self):
        _isolated_net(self.net)
        require(all(len(pin) == 32 and pin != Z for pin in
                    (self.genesis, self.rules, self.parameters, self.pool, self.guards)), "test pins")

    def check_header(self, header, *, filing=False):
        require(header._version == self.codec._version, "header version")
        require((header.net, header.genesis, header.rules, header.parameters, header.pool, header.guards)
                == (self.net, self.genesis, self.rules, self.parameters, self.pool, self.guards),
                "test header pins")
        require(header.tx_count <= self.tx_limit, "transaction count")
        require(header.package_bytes >= self.minimum_body, "package length")
        require(len(header.encode()) <= self.header_limit, "header length")
        header.check_empty_roots(receipts=not filing)

    def decode_header(self, r):
        require(r.end - r.pos in (HEADER_BYTES, BONDED_HEADER_BYTES)
                and r.end - r.pos <= self.header_limit, "header length")
        header = self.codec._read(r)
        r.finish()
        self.check_header(header)
        return header


@dataclass(frozen=True)
class SafetyBlockPins(TestBlockPins):
    codec: ClassVar[type] = SafetyHeader
    minimum_body: ClassVar[int] = SAFETY_BODY_BYTES

    def __post_init__(self):
        checked_net(self.net)
        require(all(len(pin) == 32 for pin in
                    (self.genesis, self.rules, self.parameters, self.pool, self.guards)), "founding header pins")


def item_total(rows, regular, migration):
    """Count the contextual rows before decoding or allocating any of them."""
    require(0 <= rows <= MAX_U128 and 0 <= regular <= MAX_U128 and migration in (0, 1),
            "comparison count")
    pairs = regular + migration
    require(pairs <= MAX_U128, "comparison count overflow")
    total = rows * pairs
    require(total <= MAX_U128, "item product overflow")
    require(total <= MAX_U64, "item count overflow")
    return total


def package_length(body, detached, payload_limit, package_limit):
    require(0 <= detached <= MAX_U128, "detached length overflow")
    total = body + detached
    require(0 < body <= MAX_U64 and total <= MAX_U128, "package sum overflow")
    require(detached <= payload_limit, "payload budget")
    require(total <= MAX_U64 and total <= package_limit, "availability length")
    return total


def resolve_payload(store, digest):
    payload = store.get(digest)
    if payload is None:
        raise Pending("missing-data")
    if H("edit-payload", payload) != digest:
        raise Pending("payload hash")
    return payload


def choose(tips, checkpoint):
    """Compare fully replayed histories in one domain before moving the local pin."""
    require(tips and len({(p.ids[0], p.splits) for p in tips}) == 1
            and all(p.net == p.net_at(p.height) for p in tips), "wrong-branch")
    best = min(tips, key=lambda p: (-p.chainwork, p.id))
    height, pinned = checkpoint
    require(0 <= height < len(best.ids) and best.ids[height] == pinned, "finality-conflict")
    return best


def checkpoint(parent, height):
    """Include the full ancestry in the lookback, so no recovery context is dropped."""
    require(0 <= height <= parent.height)
    return (V2 + parent.net_at(height) + parent.ids[0] + u64(height) + parent.ids[height]
            + u128(parent.work.prefix(height).total) + u64(0)
            + root(u64(i) + parent.ids[i] for i in range(height+1)))


def stamped(core, *, free, structural=False, puzzle=PUZZLE):
    bits = puzzle["StampBits"] + (puzzle["FreeBits"] if free else 0) + (puzzle.get("StructureBits", 4) if structural else 0)
    return int.from_bytes(H("commit-stamp", core), "big") < 1 << (256 - bits)


@dataclass(frozen=True)
class Session:
    """Authenticated hybrid training grant and NACRE allowance from 08 space 3."""
    public: bytes
    epoch: int
    expiry: int
    permissions: int
    limit: int
    ring: tuple = ((0, 0),) * 144
    lane: int = 0
    recipients: tuple | None = None
    co_key: bytes | None = None
    assets: tuple = ()

    def encode(self):
        require((self.public[:1], len(self.public)) in ((b"\0", 1985), (b"\1", 65), (b"\2", 34)), "session key")
        require((self.public[0] == 2) == (self.co_key is not None))
        require(0 <= self.lane < 16 and not self.permissions & ~SAFETY_SESSION_ACTIONS, "session scope")
        require(len(self.ring) == 144 and (self.limit or not any(n for _, n in self.ring)), "session ring")
        entries = (((Z, self.limit, self.ring),) if self.limit else ()) + self.assets
        limits = seq((k+u128(n) for k, n, _ in entries), 8)
        spent = seq(b"".join(u64(h)+u128(n) for h, n in ring) for _, _, ring in entries)
        recipients = option(None if self.recipients is None else seq(self.recipients, 64))
        return (u64(self.epoch) + self.public + option(self.co_key) + u64(self.expiry) + limits + recipients
                + u64(self.permissions) + u16(self.lane) + seq([]) + spent)

    def validate(self):
        from .crypto import KEY_WIDTHS, _ed_point, _p256
        self.encode()
        if self.co_key is None:
            _ed_point(self.public[-32:])
        else:
            require(self.co_key[:1] in (b"\0", b"\1") and len(self.co_key) == KEY_WIDTHS[self.co_key[0]],
                    "session co-key")
            _ed_point(self.co_key[-32:])
            _p256(self.public)

    def verify(self, proof, net, purpose, core):
        from .crypto import _passkey, signing_input
        require(len(proof) == (2 if self.co_key else 1))
        verify(self.co_key or self.public, proof[0], net, purpose, core)
        if self.co_key:
            _passkey(self.public, proof[1], signing_input(net, purpose, core)[0])

    def permits(self, sender, *recipients):
        return self.recipients is None or all(who == sender or who in self.recipients for who in recipients)

    def spend(self, h, gross, fee):
        from .transactions import debit_slot
        require(set(gross) <= {Z, *(k for k, _, _ in self.assets)}, "missing asset allowance")
        assets = tuple((k, n, debit_slot(ring, h, gross.get(k, 0), n)) for k, n, ring in self.assets)
        return replace(self.debit(h, gross.get(Z, 0)+fee), assets=assets)

    def debit(self, h, fee):
        from .transactions import debit_slot
        return replace(self, ring=debit_slot(self.ring, h, fee, self.limit))


def installed(accounts, author):
    return accounts[author].auth if author in accounts else None
