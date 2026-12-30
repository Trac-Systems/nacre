"""Public-only 09/11/14 checks, history transport and partial sampling."""
import secrets
from dataclasses import dataclass
from threading import Lock
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from .crypto import _ed_point, verify_authority
from .nbe import H, Reader, V1, V2, Z, blob, checked_net, require, u8, u16, u32
from .outcome import BASE_DRAW_BYTES, OutcomeDraw
from .records import TRANSPORT, enabled, transport_id
from .parameters import FOUNDING_MONEY, founding_table, inventory
from .scorer import Work
from .trials import V6
from .verification import (COMPARISON_BYTES, COMPARISON_PAGE_PREFIX, COMPARISON_PAGE_ROWS, DISPUTE_BYTES,
                           ROWS, WIDE_DISPUTE_BYTES, WIDE_DISPUTE_VERSION)

DELAY = inventory()[8, "StakeDelayMax"][0]
EXIT = (1 << 64) - 1 - 2 * DELAY
HELLO_VERSION = u16(7)
SAFETY_HELLO_VERSION = u16(8)
SAFETY_PARAMETER_BYTES = len(founding_table(money=FOUNDING_MONEY))


def public_kem(kem):
    require(len(kem) == 1216)
    require(int.from_bytes(kem[:32], "little") < 2**255 - 19, "noncanonical u")
    # Public constant input to RFC 7748. Never a real session key.
    fixed = X25519PrivateKey.from_private_bytes(Z)
    require(fixed.exchange(X25519PublicKey.from_public_bytes(kem[:32])) != Z)
    for i in range(32, 1184, 3):
        word = int.from_bytes(kem[i:i+3], "little")
        require(max(word >> 12, word & 4095) < 3329, "ek modulus")


@dataclass(frozen=True)
class Provider:
    peer: bytes
    kem: bytes
    signing: bytes
    stake: bytes

    def components(self):
        return self.peer, self.kem[:32], self.kem[32:], self.signing[1:-32], self.signing[-32:]

    def enroll(self, height, history, account_components, *, reactivating=False):
        """Caller supplies successful preceding epochs, checked owner, stake and status."""
        require(0 <= height < EXIT and len(history) < 1 << 64)
        require(len(self.stake) == len(self.peer) == 32)
        require(self.signing and (self.signing[0], len(self.signing)) in ((0, 1985), (1, 65)))
        _ed_point(self.peer)
        _ed_point(self.signing[-32:])
        public_kem(self.kem)
        keys = self.components()
        require(len(set(keys)) == 5 and set(keys).isdisjoint(account_components), "overlap")
        if history:
            last = history[-1]
            require(self != last, "unchanged")
            require(not reactivating or self.stake != last.stake, "fresh stake")
            prior = {component for row in history for component in row.components()}
            for old, key in zip(last.components(), keys):
                require(old == key or key not in prior, "retired component")
        return u8(52 if history else 51) + self.peer + self.kem + blob(self.signing) + self.stake


def release_height(exit_at, delay, provider=True):
    require(0 <= exit_at <= EXIT and 1 <= delay <= DELAY)
    return exit_at + max(delay, 16 if provider else 0)


def compatible(release, anchor, origin_profile, service_profile, model, cap, *, regular_reserve):
    """Profiles group 01, 02, tokenizer and scorer pins. Model already checked under S."""
    work = Work(model)
    return (0 <= release <= anchor < min(EXIT, release + 16)
            and origin_profile == service_profile and regular_reserve > 0
            and regular_reserve + work.cold + work.prefix(32767) <= cap)


def evidence_work(model, released, anchor, filing, prompt, requested, output, position, *, filing_deadline=None):
    deadline = released + 16 if filing_deadline is None else filing_deadline
    require(released <= anchor < filing <= deadline <= anchor + 16 and anchor < EXIT)
    require(prompt and 0 <= position < len(output) and requested > 0)
    require(len(prompt) + max(requested, len(output)) <= 32768)
    require(all(0 <= i < 154880 for ids in (prompt, output) for i in ids))
    work = Work(model)
    return work.cold + work.prefix(len(prompt) + position)


def hello_kinds(raw):
    """11 Hello trailing field for a peer offering the current profile."""
    r = Reader(raw, 130)
    kinds = r.items(lambda: r.uint(1), 128, 1, ordered_set=True)
    r.finish()
    require(all(enabled(i) for i in kinds), "unsupported kind")
    return kinds


def usable_announcement(tip, until, verified_keys):
    """Retain conflicting keys even after expiry until 11 §5 resolves the ambiguity."""
    return tip is not None and tip <= until and len(set(verified_keys)) == 1


@dataclass(frozen=True)
class KemAnnouncement:
    core: bytes
    authority: bytes
    net: bytes
    account: bytes
    epoch: int
    key: bytes
    valid_until: int

    @classmethod
    def decode(cls, raw, authority_bytes):
        r = Reader(raw)
        r.version()
        net, account, epoch = checked_net(r.take(8)), r.take(32), r.uint(8)
        key, valid_until = r.take(1216), r.uint(8)
        core = raw[:r.pos]
        start = r.pos
        r.blob(authority_bytes)
        r.finish()
        return cls(core, raw[start:], net, account, epoch, key, valid_until)

    def verify(self, tip):
        account = tip.book.accounts.get(self.account)
        require(tip.net == self.net and account is not None and account.auth is not None
                and account.epoch == self.epoch, "KEM account epoch")
        public_kem(self.key)
        verify_authority(self.authority, self.account, self.net, "kem-announce", self.core,
                         installed=account.auth, authority_bytes=tip.book.parameter(6, "AuthorityBytes"))


class KemDiscovery:
    """Verified public announcements shared across the peers of one branch index."""

    def __init__(self):
        self.announcements = {}

    def accept(self, raw, tip):
        require(tip is not None, "missing checked tip")
        item = KemAnnouncement.decode(raw, tip.book.parameter(6, "AuthorityBytes"))
        require(tip.height <= item.valid_until, "expired KEM announcement")
        item.verify(tip)
        scope = item.net, item.account, item.epoch
        self.announcements.setdefault(scope, set()).add(item)

    def key_at(self, tip, account):
        owner = None if tip is None else tip.book.accounts.get(account)
        if owner is None or owner.auth is None:
            return None
        announcements = self.announcements.get((tip.net, account, owner.epoch), ())
        valid = []
        for item in announcements:
            try:
                item.verify(tip)
            except ValueError:
                continue
            valid.append(item)
        until = max((item.valid_until for item in valid), default=0)
        return valid[0].key if usable_announcement(tip.height, until, (item.key for item in valid)) else None


def _hello(r, domain, split, *, policy=0):
    require(policy in (0, 1, 2), "data policy")
    r.version(SAFETY_HELLO_VERSION if policy == 2 else HELLO_VERSION)
    require(r.take(40) == domain, "wrong branch")
    actual_split = r.option(lambda: r.take(32))
    fork = domain[4:8]
    require((actual_split is None and not any(fork))
            or (actual_split is not None and any(fork) and actual_split[:4] == fork), "split digest")
    require(actual_split == split, "wrong split")
    kinds = r.items(lambda: r.uint(1), 128, ordered_set=True)
    require(all(enabled(k, policy=policy) for k in kinds), "unsupported kind")
    return kinds


def hello(data, net, genesis, split=None, *, policy=0):
    r = Reader(data, 205)
    kinds = _hello(r, route(net, genesis), split, policy=policy)
    r.finish()
    return kinds


def data_hello(protocol, data, net, genesis, split=None, *, policy=0):
    require(protocol == ("nacre-data/8" if policy == 2 else "nacre-data/7"), "data protocol")
    return hello(data, net, genesis, split, policy=policy)


def private_session(protocol):
    """Public verification supplies no private session definition."""
    require(protocol != "nacre-infer/1", "private session review and interoperability required")
    raise ValueError("unsupported private session protocol")


def topic(net, genesis):
    return H("swarm-topic", route(net, genesis))


def service_reserve(model):
    """Forward room for one future work block, even during long stretches without edits."""
    from .capacity import PanelPrice, layout_work

    return PanelPrice.of(layout_work(model.profile)).forward_regular()


def _point(r):
    return r.uint(8), r.take(32)


def _locate(r):
    r.version(V2)
    request = r.uint(8)
    anchors = r.items(lambda: _point(r), 128, 40)
    limit = r.uint(2)
    require(anchors and all(x[0] > y[0] for x, y in zip(anchors, anchors[1:])) and 1 <= limit <= 128)
    return request, anchors, limit


def locate(raw):
    """Single-chain locator. Points are hints, never accepted history."""
    r = Reader(raw, 2+8+2+128*40+2)
    query = _locate(r)
    r.finish()
    return query


def _page(r):
    r.version(V2)
    request = r.uint(8)
    common = r.option(lambda: _point(r))
    entries = r.items(lambda: _point(r), 128, 40)
    more = r.boolean()
    require(not more or entries and entries[-1][0] < U64_MAX, "no progress")
    if common is not None:
        require(all(h == common[0]+i for i, (h, _) in enumerate(entries, 1)), "page sequence")
    else:
        require(not entries, "page common")
    return request, common, entries, more


def _page_echo(reply, query):
    number, common, entries, _ = reply
    request, anchors, limit = query
    require(number == request and len(entries) <= limit and
            (common is None or common in anchors), "page echo")


def page(raw, query):
    r = Reader(raw, 2+8+41+2+128*40+1)
    reply = _page(r)
    r.finish()
    _page_echo(reply, query)
    return reply[1:]


def route(net, genesis):
    require(len(genesis) == 32)
    return checked_net(net)+genesis


def frame(body):
    require(0 < len(body) <= 8388608-4, "frame length")
    return u32(len(body))+body


def handshake(raw, expected=None):
    """11 test decoder of framed Start, or Ready when no expected field is supplied."""
    from hmac import compare_digest
    r = Reader(raw, 38)
    require(r.uint(4) == len(raw)-4, "frame length")
    r.version(V2)
    if expected is None:
        require(r.boolean(), "rejected")
    else:
        require(compare_digest(r.take(32), expected), "rejected")
    r.finish()


PART_BYTES = 1 << 20
FRAME_BYTES = 1 << 23
U64_MAX = (1 << 64) - 1
PART_TIMEOUT = 20
OUTSTANDING = 16

LIST_PROOF_BYTES = 19 + 64 * 32
LEDGER_PROOF_BYTES = 2 + 32 + 1 + 3 + PART_BYTES + 2 + 256 * 32 + 65
TX_PROOF_BYTES = 34 + 196608 + 2 * LIST_PROOF_BYTES
RECEIPT_BYTES = 79 + 32 * 290
MIN_PART_PROOF_BYTES = 34 + 1 + 7 + 19
MIN_COMPARISON_PROOF_BYTES = 147 + 34 + 49 + 19 + 4 * 32
MIN_PREPARED_COMPARISON_BYTES = 132 + ROWS * (34 + 19) + 54856 + 16936 * 32
SINGLE_ROW = b"\x01" + bytes(31)
PART_SAMPLES = 16
SAMPLE_BYTES = PART_SAMPLES * 1050680 + COMPARISON_BYTES

# Whole encoded object caps. The owner applies branch budgets to streamed objects.
_OBJECT_CAPS = {
    0: 274, 5: 3997, 6: U64_MAX, 7: 32772, 8: U64_MAX, 9: 262144,
    13: 196608, 14: 196608, 15: 196608, 16: 262149, 17: U64_MAX,
    18: 82, 19: U64_MAX, 20: U64_MAX, 21: U64_MAX, 22: 16483, 23: 131,
    24: 16777222, 25: 16384, 26: 16777216, 27: PART_BYTES, 28: 65541,
    29: PART_BYTES, 30: PART_BYTES, 31: OutcomeDraw.MAX_WIRE_BYTES, 32: SAFETY_PARAMETER_BYTES, 33: 54118,
    34: 123, 35: 20217442, 36: 70, 37: 218, 38: 34, 39: 8388608,
    40: 2323, 41: 323, 42: 565, 43: PART_BYTES, 44: PART_BYTES, 45: 179,
    46: PART_BYTES, 47: PART_BYTES, 48: 3011, 49: 148, 50: 285, 51: PART_BYTES,
    52: U64_MAX, 53: LEDGER_PROOF_BYTES, 54: 165 + LEDGER_PROOF_BYTES,
    55: 2 + TX_PROOF_BYTES + RECEIPT_BYTES + LIST_PROOF_BYTES, 56: 36 + 128 * 3997,
    57: RECEIPT_BYTES, 58: 463 + 2 + 1 + 7856 + 64, 59: 1274 + 3 + 131072,
    64: 196608, 65: 43, 67: TX_PROOF_BYTES, 69: 44 + 128 * (45 + LIST_PROOF_BYTES),
    68: 1 << 44, 70: WIDE_DISPUTE_BYTES, 71: 1050680, 72: COMPARISON_BYTES, 73: 100,
}


def _object_cap(kind):
    require(enabled(kind), "unsupported kind")
    return _OBJECT_CAPS[kind]


def _possible_length(kind, length):
    cap = _object_cap(kind)
    if not 0 < length <= cap:
        return False
    if kind in (0, 18, 23, 33, 34, 36, 37, 50, 65, 73):
        return length == cap
    if kind == 5:
        return length in (591, 3997)
    if kind == 16:
        for width in (1, 2, 3):
            raw = length - 2 - width
            if 4 <= raw <= 262144 and raw % 4 == 0 and (raw.bit_length() + 6) // 7 == width:
                return True
        return False
    if kind == 31:
        from .catalog import SAFETY_DRAW_BYTES, TEXT_DRAW_BYTES

        return (length in (BASE_DRAW_BYTES, SAFETY_DRAW_BYTES, TEXT_DRAW_BYTES)
                or OutcomeDraw.possible_wire_length(length))
    if kind == 32:
        return length in (12084, SAFETY_PARAMETER_BYTES)
    if kind == 35:
        return length in (761, 10950, 20217442)
    if kind == 38:
        return length in (26, 34)
    if kind == 41:
        return length in (291, 323)
    if kind == 49:
        return length in (116, 148)
    if kind == 71:
        return length >= MIN_PART_PROOF_BYTES
    if kind == 72:
        return length >= MIN_COMPARISON_PROOF_BYTES
    return True


def _check_historical_length(inv, policy):
    require(policy in (0, 1, 2) and enabled(inv.kind, policy=policy)
            and _possible_length(inv.kind, inv.length), "object inventory")
    if inv.kind == 31:
        from .catalog import SAFETY_DRAW_BYTES, TEXT_DRAW_BYTES

        valid = (inv.length == BASE_DRAW_BYTES if policy == 0
                 else inv.length in (SAFETY_DRAW_BYTES, TEXT_DRAW_BYTES) if policy == 2
                 else OutcomeDraw.possible_wire_length(inv.length))
        require(valid, "historical draw size")
    if inv.kind == 32:
        require(inv.length == (SAFETY_PARAMETER_BYTES if policy == 2 else 12084), "historical parameter size")
    if inv.kind == 70 and policy == 2:
        require(inv.length <= 2654, "safety dispute size")
    if policy == 0 and inv.kind == 70:
        require(inv.length <= DISPUTE_BYTES, "historical dispute size")
    if policy == 0 and inv.kind == 72:
        require(inv.length >= MIN_PREPARED_COMPARISON_BYTES, "historical comparison size")


@dataclass(frozen=True)
class Inventory:
    net: bytes
    kind: int
    id: bytes
    length: int


@dataclass(frozen=True)
class Get:
    request: int
    kind: int
    id: bytes
    offset: int
    length: int


@dataclass(frozen=True)
class Data:
    get: Get
    total: int
    content: bytes | None


@dataclass(frozen=True)
class Find:
    request: int
    kind: int
    anchor: bytes
    key: bytes
    index: int


def _inv(r, domain):
    r.version()
    net, kind, digest, length = r.take(8), r.uint(1), r.take(32), r.uint(8)
    require(net == domain[:8] and _possible_length(kind, length), "inventory")
    return Inventory(net, kind, digest, length)


def _find(r):
    r.version()
    query = Find(r.uint(8), r.uint(1), r.take(32), r.take(32), r.uint(8))
    _check_find(query)
    return query


def _check_find(query, policy=None):
    kind, key, index = query.kind, query.key, query.index
    require(policy in (None, 0, 1, 2) and len(query.anchor) == len(key) == 32
            and 0 <= index <= U64_MAX, "find selector")
    if kind in (7, 50):
        valid = key == Z and index == 0
    elif kind in (13, 15, 53, 54, 55, 57, 58, 64, 65, 67):
        valid = index == 0
    elif kind in (51, 69, 70, 71):
        valid = key == Z
    elif kind == 72:
        valid = key == Z or (policy != 0 and key == SINGLE_ROW)
    elif kind == 56:
        valid = 1 <= index <= 128
    else:
        valid = False
    require(valid, "find selector")


def _unknown_length(get):
    return get.kind not in TRANSPORT and get.offset == 0 and get.length == PART_BYTES


def _get(r):
    r.version()
    get = Get(r.uint(8), r.uint(1), r.take(32), r.uint(8), r.uint(4))
    _check_get(get)
    return get


def _check_get(get):
    cap = _object_cap(get.kind)
    require(len(get.id) == 32 and 0 <= get.offset <= U64_MAX and get.offset % PART_BYTES == 0
            and 0 < get.length <= PART_BYTES
            and (_unknown_length(get) or get.offset + get.length <= cap), "get range")


def _check_data(get, total, length):
    if length is None:
        require(total == 0, "data absence")
    else:
        expected = min(PART_BYTES, total - get.offset)
        require(get.offset < total and _possible_length(get.kind, total) and length == expected
                and (_unknown_length(get) or get.length == expected), "data range")


def _data(r):
    get = _get(r)
    total = r.uint(8)
    length = r.count(PART_BYTES) if r.boolean() else None
    _check_data(get, total, length)
    return Data(get, total, None if length is None else r.take(length))


def _genesis_point(point, domain):
    require(point is None or point[0] != 0 or point[1] == domain[8:], "point genesis")


def _control(r, domain, split, *, transfer=False, policy=0):
    r.version()
    tag = r.tag(range(9) if transfer else (0, 1, 2, 3, 6, 7, 8))
    if tag == 0:
        item = tuple(_hello(r, domain, split, policy=policy))
    elif tag == 1:
        request, anchors, limit = _locate(r)
        _genesis_point(anchors[-1], domain)
        item = request, tuple(anchors), limit
    elif tag == 2:
        request, common, entries, more = _page(r)
        _genesis_point(common, domain)
        item = request, common, tuple(entries), more
    elif tag == 3:
        item = _inv(r, domain)
    elif tag == 4:
        item = _get(r)
    elif tag == 5:
        item = _data(r)
    elif tag == 6:
        r.version()
        inv, key, first, count = _inv(r, domain), r.take(32), r.uint(8), r.uint(8)
        require(count == (inv.length + PART_BYTES - 1) // PART_BYTES
                and first + count - 1 <= U64_MAX, "feed range")
        item = inv, key, first, count
    elif tag == 7:
        item = _find(r)
    else:
        query, inv = _find(r), r.option(lambda: _inv(r, domain))
        require(inv is None or inv.kind == query.kind, "found kind")
        item = query, inv
    if policy == 2:
        if tag in (3, 6, 8):
            inv = item if tag == 3 else item[0] if tag == 6 else item[1]
            if inv is not None:
                _check_historical_length(inv, policy)
        if tag in (4, 5, 7, 8):
            query = item if tag in (4, 7) else item.get if tag == 5 else item[0]
            require(enabled(query.kind, policy=policy), "unsupported object kind")
    return tag, item


def control_packet(raw, domain, split=None, *, transfer=False, policy=0):
    """Decode a control packet. Enable Get/Data only on the remote path."""
    require(len(domain) == 40)
    checked_net(domain[:8])
    r = Reader(raw, PART_BYTES + 70 if transfer else 5177)
    packet = _control(r, domain, split, transfer=transfer, policy=policy)
    r.finish()
    return packet


@dataclass(frozen=True)
class RouteMessage:
    direction: int
    tag: int
    request: int
    route: bytes | None
    peer: bytes | None
    value: object


def route_message(raw, direction, domains):
    """Decode a framed route exchange, PeerEvent or Ack from authenticated IPC."""
    r = Reader(raw, FRAME_BYTES)
    require(r.uint(4) == len(raw)-4, "frame length")
    r.version()
    require(direction in (0, 1) and r.uint(1) == direction, "IPC direction")
    tag = r.tag((3, 4, 9) if direction == 0 else (1, 2, 3, 6, 7))
    request = r.uint(8)
    require(bool(request) == (direction == 0 or tag in (1, 2, 7)), "IPC handle")
    domain = peer = None
    if direction == 1 and tag == 3:
        peer = r.take(32)
        value = r.boolean(), r.boolean()
    elif direction == 1 and tag == 7:
        value = r.tag((0, 1, 2))
    else:
        domain = r.take(40)
        require(domain in domains, "IPC route")
        checked_net(domain[:8])
        if direction == 0 and tag == 3:
            get = _get(r)
            require(get.request == request, "fetch handle")
            value = get, tuple(r.items(lambda: r.take(32), 16, 32))
        else:
            peer = r.take(32)
            if (direction, tag) in ((0, 4), (1, 1)):
                value = _data(r)
                require(direction == 0 or value.get.request == request, "fetch result handle")
            elif tag == 2:
                value = _get(r)
            else:
                selection = domains[domain]
                value = _control(r, domain, selection[0], policy=selection[2] if len(selection) == 3 else 0)
    r.finish()
    return RouteMessage(direction, tag, request, domain, peer, value)


def _remember(pending, request, value, now, timeout=PART_TIMEOUT):
    for expired in [number for number, (deadline, _) in pending.items() if now >= deadline]:
        del pending[expired]
    require(request not in pending and len(pending) < OUTSTANDING, "duplicate or excess request")
    pending[request] = now + timeout, value


def _outstanding(pending, request, now):
    entry = pending.get(request)
    require(entry is not None and now < entry[0], "stale reply")
    return entry[1]


def _reply_number(packet):
    tag, value = packet
    if tag == 2:
        return value[0]
    if tag == 8:
        return value[0].request
    return None


class Exchange:
    """One authenticated peer and Hello context. Reset on reconnect."""

    def __init__(self, kinds):
        self.local = tuple(kinds)
        self.remote = None
        self.incoming, self.outgoing = {}, {}

    def packet(self, packet, *, inbound, now, consume=True):
        tag, value = packet
        if tag == 0:
            require(inbound and self.remote is None, "duplicate hello")
            self.remote = value
            return
        require(self.remote is not None, "missing hello")
        requests, replies = (self.incoming, self.outgoing) if inbound else (self.outgoing, self.incoming)
        if tag == 1:
            _remember(requests, value[0], packet, now)
        elif tag in (4, 7):
            if tag == 4:
                require(value.kind in (self.local if inbound else self.remote), "get capability")
            _remember(requests, value.request, packet, now)
        elif tag in (2, 5, 8):
            request = value[0] if tag == 2 else (value.get if tag == 5 else value[0]).request
            original_tag, query = _outstanding(replies, request, now)
            require(replies[request][0] <= now + PART_TIMEOUT, "reply predates query")
            if tag == 2:
                require(original_tag == 1, "page query")
                _page_echo(value, query)
            elif tag == 5:
                require(original_tag == 4 and value.get == query, "data echo")
            else:
                require(original_tag == 7 and value[0] == query, "found echo")
            if consume:
                del replies[request]

    def cancel(self, request):
        self.outgoing.pop(request, None)


class ServiceSession:
    """Core view of one authenticated child. Time is monotonic seconds."""

    def __init__(self, domains):
        """Domains map encoded Routes to (split digest or None, offered kinds)."""
        self.domains = dict(domains)
        self.peers = {}
        self.pending = {}
        self.serves = {}
        self.last = 0

    def disconnect(self, peer=None):
        if peer is None:
            self.peers.clear()
            self.pending.clear()
            self.serves.clear()
            # Core handles remain fresh across child generations.
            return
        self.peers = {scope: context for scope, context in self.peers.items() if scope[1] != peer}
        self.serves = {scope: handles for scope, handles in self.serves.items() if scope[1] != peer}
        for handle, (_, (msg, _)) in list(self.pending.items()):
            if (msg.tag == 3 and msg.value[1] == (peer,)) or (msg.tag == 9 and msg.peer == peer):
                self.cancel(handle)

    def expire(self, now):
        for handle, (deadline, _) in list(self.pending.items()):
            if now >= deadline:
                self.cancel(handle)

    def cancel(self, handle):
        original = self.pending.pop(handle, None)
        if original is None:
            return
        _, (msg, sent) = original
        if msg.tag == 9 and msg.value[0] in (1, 7):
            context = self.peers.get((msg.route, msg.peer))
            if context is not None:
                tag, query = msg.value
                number = query[0] if tag == 1 else query.request
                entry = context.outgoing.get(number)
                if entry is not None and entry[0] == sent + PART_TIMEOUT:
                    context.cancel(number)

    def send(self, raw, now):
        msg = route_message(raw, 0, self.domains)
        self.expire(now)
        scope = msg.route, msg.peer
        context = self.peers.get(scope)
        if msg.tag == 4:
            handles = self.serves.get(scope, {})
            require(context is not None and msg.value.get == _outstanding(handles, msg.request, now), "serve echo")
            context.packet((5, msg.value), inbound=False, now=now)
            del handles[msg.request]
            return msg
        require(self.last < msg.request and len(self.pending) < OUTSTANDING, "local handle")
        if msg.tag == 9:
            if msg.value[0] == 0:
                require(msg.value[1] == tuple(self.domains[msg.route][1]), "local hello")
            else:
                require(context is not None, "missing hello")
                number = _reply_number(msg.value)
                require(number is None or all(
                    pending.tag != 9 or (pending.route, pending.peer) != scope
                    or _reply_number(pending.value) != number for _, (pending, _) in self.pending.values()
                ), "control response already queued")
                context.packet(msg.value, inbound=False, now=now, consume=False)
        _remember(self.pending, msg.request, (msg, now), now, PART_TIMEOUT if msg.tag == 3 else 10)
        self.last = msg.request
        return msg

    def receive(self, raw, now):
        msg = route_message(raw, 1, self.domains)
        self.expire(now)
        scope = msg.route, msg.peer
        context = self.peers.get(scope)
        if msg.tag == 3:
            if not msg.value[0]:
                self.disconnect(msg.peer)
        elif msg.tag == 7:
            original, sent = _outstanding(self.pending, msg.request, now)
            require(original.tag == 9, "ack reply type")
            if msg.value == 0:
                del self.pending[msg.request]
                reply_context = self.peers.get((original.route, original.peer))
                number = _reply_number(original.value)
                if reply_context is not None and number is not None:
                    entry = reply_context.incoming.get(number)
                    if entry is not None and sent < entry[0] <= sent + PART_TIMEOUT:
                        reply_context.packet(original.value, inbound=False, now=sent)
            else:
                self.cancel(msg.request)
        elif msg.tag == 6:
            if context is None:
                require(msg.value[0] == 0 and len(self.peers) < 64 * len(self.domains), "missing hello or peer quota")
                context = Exchange(self.domains[msg.route][1])
                context.packet(msg.value, inbound=True, now=now)
                self.peers[scope] = context
            else:
                context.packet(msg.value, inbound=True, now=now)
        else:
            require(context is not None, "missing hello")
            if msg.tag == 2:
                handles = self.serves.setdefault(scope, {})
                _remember(handles, msg.request, msg.value, now)
                try:
                    context.packet((4, msg.value), inbound=True, now=now)
                except ValueError:
                    del handles[msg.request]
                    raise
            else:
                original, _ = _outstanding(self.pending, msg.request, now)
                require(original.tag == 3 and original.route == msg.route, "fetch route")
                get, hints = original.value
                require((not hints or msg.peer in hints) and get.kind in context.remote
                        and msg.value.get == get, "fetch echo")
                del self.pending[msg.request]
        return msg


class _Parts(dict):
    """Received parts by offset, including holes reopened by local eviction."""

    def __init__(self, owner):
        super().__init__()
        self._owner = owner

    def _reopen(self, offset):
        self._owner._next_missing = min(self._owner._next_missing, offset)

    def __setitem__(self, offset, content):
        total = self._owner.total
        require(total is not None and 0 <= offset < total and offset % PART_BYTES == 0
                and len(content) == min(PART_BYTES, total - offset), "download part range")
        super().__setitem__(offset, content)

    def __delitem__(self, offset):
        super().__delitem__(offset)
        self._reopen(offset)

    def pop(self, *args):
        present = bool(args) and args[0] in self
        value = super().pop(*args)
        if present:
            self._reopen(args[0])
        return value

    def popitem(self):
        item = super().popitem()
        self._reopen(item[0])
        return item

    def clear(self):
        super().clear()
        self._reopen(0)

    def update(self, *args, **kwargs):
        for offset, content in dict(*args, **kwargs).items():
            self[offset] = content

    def setdefault(self, offset, content=None):
        if offset not in self:
            self[offset] = content
        return self[offset]

    def __ior__(self, other):
        self.update(other)
        return self


class Download:
    """One bounded copy. The session matches the live request before staging."""

    def __init__(self, domain, peer, kind, digest, length, budget):
        self.domain, self.peer, self.kind, self.id = domain, peer, kind, digest
        self.total, self.budget = length, min(_object_cap(kind), budget)
        self._expected = length
        require(len(domain) == 40 and len(peer) == len(digest) == 32)
        checked_net(domain[:8])
        require(self.budget > 0 and (kind not in TRANSPORT if length is None else
                                    length <= self.budget and _possible_length(kind, length)), "download length")
        self._next_missing = 0
        self.parts = _Parts(self)

    def get(self, request, offset):
        require(offset >= 0 and offset % PART_BYTES == 0, "part alignment")
        if self.total is None:
            require(offset == 0, "unknown download length")
            length = PART_BYTES
        else:
            require(offset < self.total, "part offset")
            length = min(PART_BYTES, self.total-offset)
        return Get(request, self.kind, self.id, offset, length)

    def accept(self, expected, reply):
        require((reply.direction, reply.tag, reply.route, reply.peer) == (1, 1, self.domain, self.peer)
                and (expected.kind, expected.id) == (self.kind, self.id), "download scope")
        data = reply.value
        require(self.total is not None or expected == self.get(expected.request, 0), "unknown download range")
        require(data.get == expected and (data.total == 0 or self.total in (None, data.total)), "data echo")
        _check_get(data.get)
        _check_data(data.get, data.total, None if data.content is None else len(data.content))
        if data.content is None:
            return
        require(data.total <= self.budget, "download budget")
        previous = self.parts.get(expected.offset)
        if previous is not None:
            require(previous == data.content, "conflicting download part")
            return
        self.total = data.total
        self.parts[expected.offset] = data.content

    def restart_from(self, peer):
        """A different source starts a new unverified copy."""
        require(len(peer) == 32, "download peer")
        if peer != self.peer:
            self.parts.clear()
            self._next_missing = 0
            self.total = self._expected
            self.peer = peer

    def missing(self):
        while self._next_missing in self.parts:
            self._next_missing += len(self.parts[self._next_missing])
        return None if self._next_missing == self.total else self._next_missing

    def finish(self):
        if self.missing() is not None:
            return None
        return b"".join(self._ordered_parts())

    def finish_into(self, output):
        """Write a complete copy to a caller-reserved sink in bounded slices."""
        if self.missing() is not None:
            return False
        for part in self._ordered_parts():
            remaining = memoryview(part)
            while remaining:
                written = output.write(remaining)
                if written is None or not 0 < written <= len(remaining):
                    raise OSError("short download write")
                remaining = remaining[written:]
        return True

    def _ordered_parts(self):
        for offset in range(0, self.total, PART_BYTES):
            yield self.parts[offset]


def _historical_domain(domain, header):
    require(len(domain) == 40 and header.net[:4] == domain[:4] and header.genesis == domain[8:],
            "historical header domain")
    checked_net(domain[:8])


def _public_dispute(wire, policy):
    from .verification import check_dispute_bounds, decode_dispute, policy1_dispute_location

    if policy == 1:
        return policy1_dispute_location(wire)
    if policy == 2:
        from .proofs import safety_item_location

        block, _, _, index, count = safety_item_location(wire)
        return block, index, count
    check_dispute_bounds(wire)
    target, _, path = decode_dispute(wire)
    reader = Reader(path)
    reader.version()
    return target, reader.uint(8), reader.uint(8)


def check_transport_object(inv, wire, domain, *, policy, header=None, pins=None, limits=None, admission=None,
                           commit_limits=None):
    """Check transport bytes in the selected owner grammar before owner replay."""
    from .admission import AdmissionRules, Commitment, Reveal
    from .consensus import Header, Pending, SafetyHeader
    from .crypto import transaction_version
    from .transactions import ExamLimits, Tx, decode_signed

    kind = inv.kind
    require(len(domain) == 40 and inv.net == domain[:8] and inv.length == len(wire), "object inventory")
    _check_historical_length(inv, policy)
    checked_net(domain[:8])
    if header is not None:
        _historical_domain(domain, header)
        require(header._version == u16(6 + policy), "historical object version")
    expected_net = domain[:8] if header is None else header.net
    admission = admission if admission is not None else AdmissionRules()
    if kind in (5, 6, 8, 9):
        require(wire[:2] == u16(6 + policy), "historical object version")
        if kind == 5:
            if header is not None:
                require(wire == header.encode(), "historical header")
                owner = header
            elif policy == 2:
                if pins is None:
                    raise Pending("missing historical header pins")
                owner = pins.decode_header(Reader(wire))
                require(isinstance(owner, SafetyHeader), "founding header pins")
            elif policy:
                if pins is None:
                    raise Pending("missing historical header pins")
                owner = pins.decode_header(Reader(wire))
            else:
                owner = Header.decode(wire, limits)
            _historical_domain(domain, owner)
            require(owner.net == expected_net and (header is None or owner.id == header.id), "object domain")
            digest = owner.id
        elif kind == 6:
            digest = H("block-body", wire)
            if header is not None:
                require(digest == header.body_id, "body commitment")
        elif kind == 8:
            if commit_limits is None:
                raise Pending("missing commitment start limits")
            r = Reader(wire, inv.length)
            owner = Commitment.read(r, commit_limits, admission, policy=policy)
            r.finish()
            require(owner.net == expected_net, "object domain")
            require(owner.encode(admission.authority_bytes) == wire, "commitment encoding")
            digest = owner.id
        else:
            owner = Reveal.decode(wire, admission, policy=policy)
            require(owner.net == expected_net, "object domain")
            require(owner.encode(admission.authority_bytes) == wire, "reveal encoding")
            digest = owner.id
    elif kind in (13, 14):
        require(wire[:2] == (u16(3) if policy == 2 else transaction_version(policy)), "historical object version")
        tx_limits = ExamLimits(settings=limits, policy=policy)
        if kind == 13:
            tx, _, _, _ = decode_signed(wire, tx_limits)
            core = tx.encode()
            require(wire[2:2 + len(core)] == core, "transaction encoding")
            digest = transport_id(kind, wire)
        else:
            r = Reader(wire, inv.length)
            tx = Tx.read(r, tx_limits)
            r.finish()
            require(tx.encode() == wire, "transaction encoding")
            digest = tx.id
        require(tx.net == expected_net, "object domain")
    elif kind in (30, 31, 32) and policy == 2:
        from .catalog import check_safety_draw, check_safety_pool
        from .parameters import decode

        if kind == 30:
            suites = check_safety_pool(wire)
            require(header is None or suites == header.guards, "pool suites")
            digest = H("exam-pool", wire)
            require(header is None or digest == header.pool, "pool commitment")
        elif kind == 31:
            check_safety_draw(wire)
            digest = H("exam-items", wire)
        else:
            decode(wire, founding=True)
            digest = H("parameters", wire)
            require(header is None or digest == header.parameters, "parameter commitment")
    elif kind == 56 and policy == 2:
        r = Reader(wire)
        r.version(SAFETY_HELLO_VERSION)
        r.take(32)
        count = r.count(128, 591)
        require(count > 0, "ancestry count")
        for _ in range(count):
            SafetyHeader.read(r, rows=None)
        r.finish()
        digest = transport_id(kind, wire)
    elif kind == 70:
        target, index, count = _public_dispute(wire, policy)
        if header is not None:
            require(target == header.id and index < count == header.item_count, "dispute index")
        digest = transport_id(kind, wire)
    else:
        raise ValueError("unsupported transport owner")
    require(digest == inv.id, "object digest")


_INLINE_THRESHOLDS = {
    "headers": {5: 0}, "blocks": {5: COMPARISON_BYTES, 6: COMPARISON_BYTES},
    "commits": {8: 8192}, "reveals": {9: 16384}, "txs": {13: 65536}, "disputes": {70: DISPUTE_BYTES},
}


def proof_gossip(raw, domain, family, *, policy, header=None, pins=None, limits=None, admission=None,
                 commit_limits=None):
    """Decode 11 gossip for the block, training, transaction and evidence routes."""
    require(len(domain) == 40 and policy in (0, 1, 2), "gossip domain")
    checked_net(domain[:8])
    r = Reader(raw, COMPARISON_BYTES + 58)
    r.version()
    inv = _inv(r, domain)
    caps = _INLINE_THRESHOLDS.get(family, {})
    require(inv.kind in caps, "gossip family")
    if header is not None and inv.kind in (8, 9, 13):
        require(header.net == domain[:8], "gossip domain")
    _check_historical_length(inv, policy)
    if r.boolean():
        length = r.count(caps[inv.kind])
        require(length == inv.length, "inline length")
        wire = r.take(length)
        check_transport_object(inv, wire, domain, policy=policy, header=header, pins=pins,
                               limits=limits, admission=admission, commit_limits=commit_limits)
    else:
        wire = None
    r.finish()
    return inv, wire


@dataclass(frozen=True)
class ProofReply:
    query: Find
    inventory: Inventory
    wire: bytes

    @classmethod
    def from_download(cls, query, inv, download):
        require((inv.net, inv.kind, inv.id, inv.length) ==
                (download.domain[:8], download.kind, download.id, download.total), "sample download")
        wire = download.finish()
        return None if wire is None else cls(query, inv, wire)


def _sample_inventory(query, inv, domain, remaining, policy):
    require(inv.net == domain[:8] and inv.kind == query.kind, "sample inventory")
    require(inv.length <= remaining, "sample byte budget")
    if policy is None:
        require(_possible_length(query.kind, inv.length), "sample length")
    else:
        _check_historical_length(inv, policy)


def sample_download(query, found, domain, peer, remaining, *, policy=None):
    """Reserve a bulk request from its echoed Found and remaining byte allowance."""
    _check_find(query, policy)
    echoed, inv = found
    require(echoed == query, "found echo")
    if inv is None:
        return None
    _sample_inventory(query, inv, domain, remaining, policy)
    return Download(domain, peer, query.kind, inv.id, inv.length, remaining)


def serve_sample(query, domain, archive):
    """Answer one Find using an open PartProofs or ComparisonProofs archive."""
    from .consensus import V7, V8
    from .proofs import ComparisonProofs, PartProofs

    header = archive.header
    _historical_domain(domain, header)
    _check_find(query, {V7: 1, V8: 2}.get(header._version, 0))
    require(query.anchor == header.id, "sample target")
    if isinstance(archive, PartProofs):
        require(query.kind == 71, "part selector")
        wire = archive.get(query.index)
    else:
        require(isinstance(archive, ComparisonProofs) and query.kind in (70, 72), "sample selector")
        if query.kind == 70:
            wire = archive.item(query.index)
        else:
            wire = archive.get(query.index, single=query.key == SINGLE_ROW)
    return ProofReply(query, Inventory(domain[:8], query.kind, transport_id(query.kind, wire), len(wire)), wire)


def _sample_wire(query, reply, domain, remaining, *, policy=None):
    from .consensus import Pending

    if reply is None:
        raise Pending("missing requested sample")
    inv = reply.inventory
    require(reply.query == query, "found echo")
    _check_find(query, policy)
    _sample_inventory(query, inv, domain, remaining, policy)
    require(len(reply.wire) == inv.length, "sample length")
    require(transport_id(query.kind, reply.wire) == inv.id, "sample digest")
    return reply.wire


def comparison_preflight(layout, count, settings):
    """Return all-page bytes and both endpoints' generated history work."""
    from .nbe import MAX_U128

    rows = layout.rows
    require(layout.wide and 0 < rows <= count <= U64_MAX and count % rows == 0, "item count")
    pages = (rows + COMPARISON_PAGE_ROWS - 1) // COMPARISON_PAGE_ROWS
    size = COMPARISON_PAGE_PREFIX * pages + layout.pair_bounds()[1] + rows * (53 + 32 * (count - 1).bit_length())
    extra = sum(settings[5, key][0] for key in ("OutcomeBuild", "OutcomeCheck"))
    units = 2 * extra * sum(band.quota * band.factor for band in layout.draw.schedule.bands)
    require(0 <= size <= MAX_U128 and 0 <= units <= MAX_U128, "comparison sample overflow")
    return size, units


@dataclass(frozen=True)
class PartialReport:
    mode: str
    statistics: dict | None
    scores: str
    context_checked: bool
    archives: tuple
    skipped: tuple
    response_bytes: int
    comparison_bytes: int
    parts_checked: int
    score_checks: int


class PartialSampler:
    """One checked header and one stable private draw, including on retry.

    The caller checks ancestry and archive agreement before supplying the
    header. fetch(query, maximum_bytes) completes Find and bulk using
    sample_download, returning ProofReply or None. models is a verified local
    cache keyed by manifest ID. Accessing it must never fetch data.
    """

    def __init__(self, header, domain, archives, resources, *, settings=None,
                 context=None, jobs=None, models=None, scorer_definition=None, randbelow=None):
        from .consensus import V7, rule_values
        from .node_stream import part_count

        _historical_domain(domain, header)
        self.wide = header._version == V7
        self.settings = (settings if settings is not None else
                         jobs.settings if jobs is not None else inventory(active=self.wide))
        require(len(header.encode()) <= rule_values(self.settings, 6, "HeaderBytes")[0], "sample header size")
        self.header, self.domain, self.archives = header, domain, tuple(archives)
        require(self.archives, "validating archives")
        self.resources, self.context, self.jobs = resources, context, jobs
        self.models = models if models is not None else {}
        self.scorer_definition, self.entropy = scorer_definition, randbelow or secrets.randbelow
        self.budget = self.settings[6, "CheckBudget"][0]
        self.part_count = part_count(header.package_bytes)
        self._plan = None
        self._private_positions = None
        self._private_draw_failed = False
        self._lock = Lock()

    def _below(self, count):
        from .consensus import Pending

        try:
            index = self.entropy(count)
        except (OSError, NotImplementedError) as error:
            raise Pending("sample randomness") from error
        if type(index) is not int or not 0 <= index < count:
            raise Pending("sample randomness")
        return index

    def _select(self):
        from .consensus import Pending
        from .node_samples import sparse_draw
        from .node_stream import STREAM_MEMORY

        count = self.header.item_count
        mode, limit, work, layout = "parts-only", 0, 0, None
        if count:
            if self.context is not None:
                try:
                    layout = self.context.layout(self.header)
                except Pending:
                    pass
            if not self.wide:
                require(count % ROWS == 0, "item count")
                mode, limit = "comparison", COMPARISON_BYTES
            else:
                mode = "membership-only"
                if layout is not None and self.jobs is not None:
                    size, work = comparison_preflight(layout, count, self.settings)
                    if size <= COMPARISON_BYTES and work <= self.budget:
                        try:
                            require(self.jobs.settings == self.settings
                                    and self.jobs.resources in (None, self.resources), "sample job context")
                            with self.resources.hold(memory=self._comparison_memory(size, layout.rows)):
                                self._preflight_histories(layout.draw)
                        except Pending:
                            pass
                        else:
                            mode, limit = "comparison", size
                if mode == "membership-only":
                    limit, work = COMPARISON_PAGE_PREFIX + WIDE_DISPUTE_BYTES, 0
        with self.resources.hold(memory=STREAM_MEMORY):
            part_indices = tuple(sparse_draw(min(PART_SAMPLES, self.part_count), self.part_count, self._below))
            if mode == "parts-only":
                index = None
            elif mode == "membership-only":
                index = self._below(count)
            else:
                rows = layout.rows if layout is not None else ROWS
                offset = self._below(count // rows)
                index = offset * rows if self.wide else offset
        return part_indices, index, mode, limit, work, layout

    def _preflight_histories(self, draw):
        from .consensus import Pending
        from .families import supports_family

        if draw.decode is None:
            raise Pending("missing stored guard tokenizer")
        for position, (kind, _, _) in enumerate(draw.jobs):
            if kind >= 17:
                with self.jobs.reservation("history", draw=draw, position=position):
                    pass
        for band in draw.schedule.bands:
            family = band.family
            if not supports_family(family.id, family.generator, family.class_):
                raise Pending("missing generated history checker")
            job = self.jobs.generated_job(draw, band.first)
            with self.jobs.reservation("history", draw=draw, position=band.first, job=job):
                pass

    @staticmethod
    def _comparison_memory(limit, rows):
        # Encoded replies, decoded token IDs and their container overhead.
        return 12 * limit + 1536 * rows + 65536

    def run(self, fetch):
        from .consensus import Pending
        from .node_stream import STREAM_MEMORY
        from .proofs import PART_PROOF_BYTES, verify_part_proof
        from .verification import comparison_membership

        if self.resources is None:
            raise Pending("unknown local sample capacity")
        with self._lock:
            if self._private_draw_failed:
                raise Pending("sample randomness")
            if self._plan is None:
                self._plan = self._select()
            parts, index, mode, limit, work, layout = self._plan
            total = used = 0
            policy = int(self.wide)
            for number, part in enumerate(parts, 1):
                maximum = min(PART_PROOF_BYTES, SAMPLE_BYTES - total)
                with self.resources.hold(memory=3 * maximum + STREAM_MEMORY):
                    query = Find(number, 71, self.header.id, Z, part)
                    wire = _sample_wire(query, fetch(query, maximum), self.domain, maximum, policy=policy)
                    verify_part_proof(wire, self.header, part)
                    total += len(wire)
                    del wire
            statistics, scores, score_checks = None, "unchecked", 0
            context_checked = layout is not None
            skipped = ("body", "ledger", "delay", "upgrade", "unsampled history")
            if index is not None:
                rows = 1 if mode == "membership-only" else (layout.rows if layout is not None else ROWS)
                result = []
                with self.resources.hold(memory=self._comparison_memory(limit, rows)):
                    while len(result) < rows:
                        key = SINGLE_ROW if mode == "membership-only" else Z
                        first = index + len(result) if self.wide else index
                        query = Find(len(parts) + 1 + (len(result) // COMPARISON_PAGE_ROWS), 72, self.header.id, key, first)
                        maximum = min(limit - used, SAMPLE_BYTES - total)
                        wire = _sample_wire(query, fetch(query, maximum), self.domain, maximum, policy=policy)
                        context = self.context if layout is not None else None
                        result.extend(comparison_membership(wire, self.header, first, single=key == SINGLE_ROW,
                                                            context=context))
                        used += len(wire)
                        total += len(wire)
                        del wire
                    if mode == "comparison":
                        offset = index // rows if self.wide else index
                        statistics, scores, score_checks = self._check_comparison(offset, result, work, context_checked)
            if statistics is None:
                skipped += ("statistics",)
            if scores == "unchecked":
                skipped += ("scores",)
            return PartialReport(mode, statistics, scores, context_checked, self.archives, skipped,
                                 total, used, len(parts), score_checks)

    def _check_comparison(self, offset, rows, history_work, context_checked):
        from .consensus import Pending
        from .exam import Scores, paired_test
        from .node_stats import paired_statistics

        if self.wide:
            pair = self.context.comparison(offset)
            for row in rows:
                if row.kind >= 17:
                    self.jobs.check_endpoint(pair.draw, row.position, row.baseline, row.before_ids)
                    self.jobs.check_endpoint(pair.draw, row.position, row.child, row.after_ids)
            statistics = paired_statistics(pair, rows, self.settings)
        else:
            left = Scores(Z, Z, [row.baseline for row in rows])
            right = Scores(Z, Z, [row.child for row in rows])
            statistics = paired_test(left, right, self.settings)
        try:
            if not context_checked:
                return statistics, "unchecked", 0
            scores, checked = self._private_scores(offset, rows, self.budget - history_work)
        except Pending:
            if self._private_draw_failed:
                raise
            scores, checked = "unchecked", 0
        return statistics, scores, checked

    def _private_scores(self, offset, rows, budget):
        from contextlib import ExitStack
        from .consensus import Pending
        from .exam import grade
        from .node_samples import base_quotas, sample_price, sparse_draw, strata_for
        from .verification import Comparison, _matches_legacy

        if self.context is None or self.scorer_definition is None:
            return "unchecked", 0
        known = self.context.comparison(offset)
        models = tuple(self.models.get(digest) for digest in (known.before, known.after))
        if any(model is None for model in models):
            return "unchecked", 0
        require(tuple(model.id for model in models) == (known.before, known.after), "local score models")
        pair = Comparison(known.number, known.draw, *models, self.scorer_definition)
        bands = pair.draw.schedule.bands if self.wide else ()
        settings = self.settings
        extra = sum(settings[5, name][0] for name in ("OutcomeBuild", "OutcomeCheck")) if self.wide else 0
        if self.header.bond:
            fractions = tuple(settings[6, key][0] for key in ("SampleNumerator", "SampleDenominator", "SampleMin"))
            require(not self.wide or fractions == (1, 32, 1), "policy 1 sample fraction")
            quotas = base_quotas(*fractions)
            if sample_price(pair, quotas, bands, settings[6, "CheckLoad"][0], extra) > budget:
                return "unchecked", 0
            if self._private_positions is None:
                try:
                    self._private_positions = tuple(first + pos for first, size, count in strata_for(quotas, bands)
                                                    for pos in sparse_draw(count, size, self._below))
                except Pending:
                    self._private_draw_failed = True
                    raise
            positions = self._private_positions
        else:
            graded = tuple(n for kind, _, data in pair.draw.jobs
                           if 7 <= kind < 17 for n in grade(kind, data, None))
            work = 0
            for model in models:
                price = Work(model)
                work += sum(price.panel(graded).values())
                work += sum(band.quota * (price.generation(band.input_ids, band.output_ids) + extra * band.factor)
                            for band in bands)
            if work > budget:
                return "unchecked", 0
            positions = range(len(rows))
        with ExitStack() as stack:
            if self.wide:
                scorers = tuple(stack.enter_context(self.jobs.scorer(model, self.scorer_definition)) for model in models)
                matches = (pair.matches_committed(rows[pos], scorers, jobs=self.jobs) for pos in positions)
            else:
                scorers = stack.enter_context(pair.admitted_scorers(self.resources))
                matches = (_matches_legacy(pair, rows[pos], scorers, self.resources) for pos in positions)
            correct = True
            for matched in matches:
                correct &= matched
            return (("sampled" if self.header.bond else "complete") if correct else "mismatch"), len(positions)


class DisputedHistory:
    """Transport bundle for a sibling, independent of fork choice."""

    def __init__(self, domain, target):
        require(len(domain) == 40 and len(target) == 32)
        checked_net(domain[:8])
        self.domain, self.target = domain, target
        self.body_id = self.evidence = None
        self.query = None
        self.objects = {}

    def header(self):
        return self.objects.get(5)

    def expect_body(self, body_id):
        require(len(body_id) == 32 and self.body_id in (None, body_id), "conflicting body commitment")
        self.body_id = body_id

    def expect_evidence(self, evidence, *, query=None):
        require(evidence.net == self.domain[:8] and evidence.kind in (64, 70)
                and (self.evidence is None or evidence.kind == self.evidence.kind)
                and _possible_length(evidence.kind, evidence.length), "dispute inventory")
        require(query is None or (query.kind, query.anchor) == (evidence.kind, self.target),
                "dispute query")
        if query is not None:
            require((query.key == Z and 0 <= query.index <= U64_MAX) if query.kind == 70 else query.index == 0,
                    "dispute selector")
        self.query = query
        if evidence != self.evidence:
            self.evidence = evidence
            self.objects.pop(evidence.kind, None)

    def stage(self, copy):
        from .consensus import V7

        kind = copy.kind
        ids = {5: self.target, 6: self.body_id}
        if self.evidence is not None:
            ids[self.evidence.kind] = self.evidence.id
        require(copy.domain == self.domain and ids.get(kind) == copy.id, "history scope")
        wire = copy.finish()
        if wire is None:
            return False
        if kind in (5, 6):
            require(wire.startswith((V2, V6, V7)), "history version")
            if kind == 5:
                require(wire[2:6] == self.domain[:4] and wire[10:42] == self.domain[8:], "historical header domain")
            digest = H("block-header" if kind == 5 else "block-body", wire)
        else:
            versions = (V2, WIDE_DISPUTE_VERSION) if kind == 70 else (V1,)
            require(wire.startswith(versions) and len(wire) == self.evidence.length
                    and (kind != 70 or wire[2:34] == self.target), "dispute binding")
            digest = transport_id(kind, wire)
        require(digest == copy.id, "history digest")
        self.objects[kind] = wire
        return True

    def resolve(self, check, *, pins=None, settings=None):
        from .consensus import V7, Header, Pending
        if self.evidence is None:
            raise Pending("missing-data")
        kinds = (5, 6, self.evidence.kind)
        if any(kind not in self.objects for kind in kinds):
            raise Pending("missing-data")
        raw_header, body = self.objects[5], self.objects[6]
        active = raw_header[:2] == V7
        if active and pins is None:
            raise Pending("missing historical header pins")
        target = pins.decode_header(Reader(raw_header)) if active else Header.decode(raw_header, settings)
        require(raw_header[:2] == body[:2] and H("block-body", body) == target.body_id, "historical body")
        if self.evidence.kind == 70:
            block, index, count = _public_dispute(self.objects[70], int(active))
            require(block == target.id and index < count == target.item_count
                    and (self.query is None or index == self.query.index), "dispute index")
        return check(*(self.objects[kind] for kind in kinds))
