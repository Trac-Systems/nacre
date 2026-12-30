"""06 training records, registration burns, and accepted-only limits."""
from bisect import bisect_left
from collections import defaultdict
from contextlib import nullcontext
from dataclasses import dataclass, fields, replace
from types import MappingProxyType

from blake3 import blake3

from .authority import eligible_session, verify_pledge
from .capacity import Capacity, CapacityRules, EditLimits, edit_limits, keep, scaled, work_charge
from .crypto import (
    SAFETY_POLICY, read_key, read_proof, read_rule, training_version, validate_rule, verify, verify_authority,
    verify_session,
)
from .edits import (
    CLEAR, ENABLE, PRESERVING, RELEASE, Change, Locks, _charges, _check_sequence, _coordinate_map, _disjoint,
)
from .ledger import Account
from .model import MAX_U64, MAX_U128, Region
from .nbe import H, Reader, V1, V2, blob, checked_net, option, require, root, u8, u32, u64, u128, varint
from .trials import MissingTrialData, Trial, check_expected_landing, check_trial_headroom


@dataclass(frozen=True)
class AdmissionRules:
    registrations: int = 4
    registration_bytes: int = 16777216
    commit_bytes: int = 9437184
    reveal_bytes: int = 65536
    authority_bytes: int = 32768
    key_bytes: int = 4096
    sig_bytes: int = 8192
    signed_tx_bytes: int = 65536
    winners: int = 8
    maturity: int = 100
    free_trial: int = 3
    commit_base: int = 1000
    commit_use: int = 100
    commit_structure: int = 100000
    stamp_bits: int = 20
    structure_bits: int = 4
    free_bits: int = 4
    author_pledge: int | None = None


def _hashes(*items):
    require(all(len(item) == 32 for item in items), "training hash")
    return b"".join(items)


def _domain(net, anchor, start, trial, policy):
    return training_version(policy) + checked_net(net) + _hashes(anchor) + u64(start) + u64(trial)


def _read_domain(reader, policy):
    reader.version(training_version(policy))
    return checked_net(reader.take(8)), reader.take(32), reader.uint(8), reader.uint(8)


def hide_payload(net, anchor, start, trial, author, salt, payload, *, policy=0):
    """Bind the caller's fresh secret salt to this author's signed context."""
    data = _domain(net, anchor, start, trial, policy) + _hashes(author, salt, payload)
    return H("commit-hide", data)


@dataclass(frozen=True)
class Declaration:
    raw: bytes
    rebase: bool
    height: int
    changes: tuple
    uses: tuple

    @classmethod
    def read(cls, reader, limits):
        start = reader.pos
        reader.version(V2)
        rebase, height = reader.boolean(), reader.uint(8)
        changes = []
        for _ in range(reader.count(limits.operations)):
            reader.reserve_record_memory(384)
            changes.append(Change.read(reader, reader.tag(range(7))))
            require(reader.pos - start <= limits.declaration, "declaration bytes")
        uses = []
        previous = None
        for _ in range(reader.count(limits.uses, 27)):
            # A Use owns a Region, up to three axis tuples, and decoded integers.
            reader.reserve_record_memory(768)
            offset = reader.pos
            mode, region, expected = reader.uint(1), Region.read(reader), reader.uint(8)
            current = (offset, reader.pos)
            require(previous is None or reader.range_less(previous, current), "declaration order")
            require(reader.pos - start <= limits.declaration, "declaration bytes")
            uses.append((mode, region, expected))
            previous = current
        require(reader.pos - start <= limits.declaration, "declaration bytes")
        return cls(reader.range_bytes(start, reader.pos), rebase, height, tuple(changes), tuple(uses))


def read_authority(reader, rules):
    length = reader.count(rules.authority_bytes)
    content = reader.range_bytes(reader.pos, reader.pos + length)
    reader.skip(length)
    r = Reader(content)
    r.version(V1)
    signer = r.tag((0, 1, 2, 3))
    if signer == 1:
        r.take(4)
    elif signer == 3:
        key = Reader(r.blob(rules.key_bytes))
        read_key(key, hybrid_only=True)
        key.finish()
        grant = Reader(r.blob(rules.sig_bytes))
        tag = grant.tag((0, 1))
        grant.take((3373, 7920)[tag])
        grant.finish()

    r.option(lambda: read_rule(r))
    read_proof(r)
    r.finish()
    return content


@dataclass(frozen=True)
class Commitment:
    net: bytes
    anchor: bytes
    start: int
    trial: int
    rules: bytes
    pool: bytes
    author: bytes
    payer: bytes
    hidden: bytes
    bounty: bytes | None
    expected: bytes | None
    declared: Declaration
    fee: int
    stamp: int
    auth: bytes  # Authority content, without the bytes field's length prefix.
    sponsor: bytes | None = None
    policy: int = 0
    deposit: int = 0
    repair_only: bool = False
    risk_auth: bytes | None = None

    @property
    def domain(self):
        return _domain(self.net, self.anchor, self.start, self.trial, self.policy)

    @property
    def core(self):
        safety = b""
        if self.policy == SAFETY_POLICY:
            require(type(self.repair_only) is bool, "repair mode")
            safety = u128(self.deposit) + u8(self.repair_only)
        else:
            require(self.deposit == 0 and not self.repair_only and self.risk_auth is None, "pledge policy")
        return (self.domain + _hashes(self.rules, self.pool, self.author, self.payer, self.hidden)
                + option(None if self.bounty is None else _hashes(self.bounty))
                + option(None if self.expected is None else _hashes(self.expected))
                + self.declared.raw + u128(self.fee) + safety + u64(self.stamp))

    def encode(self, authority_bytes=32768):
        extra = b""
        if self.policy == SAFETY_POLICY:
            require(self.risk_auth is not None, "missing pledge authority")
            extra = blob(self.risk_auth, authority_bytes)
        return self.core + blob(self.auth, authority_bytes) + option(
            None if self.sponsor is None else blob(self.sponsor, authority_bytes)) + extra

    @property
    def id(self):
        # The active AuthorityBytes bound belongs to the decoder.
        return H("commit", self.encode(MAX_U64))

    @property
    def core_id(self):
        return H("commit-core", self.core)

    @classmethod
    def read(cls, reader, limits_for_start, rules=AdmissionRules(), *, policy=0):
        offset = reader.pos
        net, anchor, start, trial = _read_domain(reader, policy)
        limits, exponent = limits_for_start(start)
        rules_id, pool = reader.take(32), reader.take(32)
        author, payer, hidden = reader.take(32), reader.take(32), reader.take(32)
        bounty, expected = reader.option(lambda: reader.take(32)), reader.option(lambda: reader.take(32))
        declaration = Declaration.read(reader, limits)
        fee = reader.uint(16)
        deposit, repair = (reader.uint(16), reader.boolean()) if policy == SAFETY_POLICY else (0, False)
        stamp = reader.uint(8)
        auth = read_authority(reader, rules)
        sponsor = reader.option(lambda: read_authority(reader, rules))
        risk = read_authority(reader, rules) if policy == SAFETY_POLICY else None
        require(reader.pos - offset <= scaled(rules.commit_bytes, exponent), "commit bytes")
        return cls(net, anchor, start, trial, rules_id, pool, author, payer, hidden, bounty, expected,
                   declaration, fee, stamp, auth, sponsor, policy, deposit, repair, risk)


@dataclass(frozen=True)
class Reveal:
    net: bytes
    anchor: bytes
    start: int
    trial: int
    commit: bytes
    author: bytes
    draw: bytes
    salt: bytes
    payload: bytes
    length: int
    signals: int
    auth: bytes
    policy: int = 0

    @property
    def core(self):
        return (_domain(self.net, self.anchor, self.start, self.trial, self.policy)
                + _hashes(self.commit, self.author, self.draw, self.salt, self.payload)
                + u64(self.length) + u32(self.signals))

    def encode(self, authority_bytes=32768):
        return self.core + blob(self.auth, authority_bytes)

    @property
    def id(self):
        return H("reveal", self.encode(MAX_U64))

    @classmethod
    def read(cls, reader, rules=AdmissionRules(), *, policy=0):
        offset = reader.pos
        domain = _read_domain(reader, policy)
        hashes = tuple(reader.take(32) for _ in range(5))
        result = cls(*domain, *hashes, reader.uint(8), reader.uint(4),
                     read_authority(reader, rules), policy)
        require(reader.pos - offset <= rules.reveal_bytes, "reveal bytes")
        return result

    @classmethod
    def decode(cls, data, rules=AdmissionRules(), *, policy=0):
        reader = Reader(data, rules.reveal_bytes)
        result = cls.read(reader, rules, policy=policy)
        reader.finish()
        return result


@dataclass(frozen=True)
class TrialContext:
    trial: Trial
    net: bytes
    anchor: bytes
    rules: bytes
    pool: bytes
    capacity: Capacity
    snapshot: object
    admission: AdmissionRules = AdmissionRules()
    policy: int = 0
    capacity_rules: CapacityRules = CapacityRules()

    def __post_init__(self):
        training_version(self.policy)
        if self.policy == SAFETY_POLICY:
            require(self.admission.author_pledge is not None, "signing policy requires bound pledge terms")
            check_trial_headroom(self.trial.b, self.admission.maturity, safety=True)


@dataclass(frozen=True, slots=True)
class RegistrationFrame:
    trial: Trial
    capacity: Capacity
    admission: AdmissionRules
    policy: int
    capacity_rules: CapacityRules = CapacityRules()


@dataclass(frozen=True)
class RegistrationState:
    accounts: object
    sessions: object
    live: tuple = ()
    bounties: object = None
    stakes: object = None
    journal: object = None

    @classmethod
    def from_ledger(cls, ledger, live=()):
        return cls(ledger.accounts, ledger.sessions, live, ledger.bounties, ledger.stakes, ledger)


@dataclass(frozen=True)
class Registered:
    commit: Commitment
    height: int
    deadline: int
    locks: object


@dataclass(frozen=True)
class RegistrationResult:
    state: RegistrationState
    registered: tuple
    skipped: tuple
    burned: int


class _ChargedRegion(Region):
    def chunks(self, profile):
        tensor = self.resolve(profile)
        if not tensor.tiled:
            yield from super().chunks(profile)
            return
        (row, end_row), (col, end_col) = self.axes
        for column_tile in range(col // 256, (end_col - 1) // 256 + 1):
            for row_tile in range(row // 256, (end_row - 1) // 256 + 1):
                yield tensor.address((256 * row_tile, 256 * column_tile))[0]


def work_only(start, index, rules):
    return start <= rules.maturity or index >= rules.free_trial


def registration_fee(trial, uses, structural=False, rules=AdmissionRules()):
    return registration_price(trial.a, trial.j, uses, structural, rules)


def registration_price(start, index, uses, structural, rules):
    require(uses >= 0, "declared uses")
    fee = 0 if work_only(start, index, rules) else (
        rules.commit_base + rules.commit_use * uses + rules.commit_structure * bool(structural))
    require(fee <= MAX_U128, "registration fee")
    return fee


def read_registration_list(reader, contexts, height, *, rules=AdmissionRules()):
    """Read the count and stream the canonical registration records."""
    return read_registration_records(reader, reader.varint(), contexts, height, rules=rules)


def read_registration_records(reader, count, contexts, height, *, rules=AdmissionRules(), collect=True):
    """Read records after the outer count. Framing alone can discard each decoded record."""
    def start_terms(start):
        context = contexts.get(start)
        require(context is not None and context.trial.a <= height <= context.trial.c, "inactive registration start")
        return edit_limits(context.capacity, context.capacity_rules), context.capacity.registrations

    caps = sum(scaled(context.admission.registrations, context.capacity.registrations, MAX_U64)
               for context in contexts.values() if context.trial.a <= height <= context.trial.c)
    require(0 <= count <= caps and count * 244 <= reader.end - reader.pos, "length")
    records, previous = [], None
    counts, sizes = defaultdict(int), defaultdict(int)
    for _ in range(count):
        at = reader.pos
        # Use the start field only to find its checked snapshot. The version
        # and all other fields are still checked by Commitment.read.
        start = int.from_bytes(reader.range_bytes(at + 42, at + 50, retain=False), "little")
        context = contexts.get(start)
        policy = context.policy if context is not None else 0
        if start not in counts:
            reader.reserve_record_memory(256)
        with (nullcontext() if collect else reader.record_buffers()):
            # Commitment and Declaration metadata, fixed fields and list entries.
            reader.reserve_record_memory(2048)
            terms = context.admission if context is not None else rules
            record = Commitment.read(reader, start_terms, terms, policy=policy)
            current = (at, reader.pos)
            require(previous is None or reader.range_less(previous, current), "registration order")
            previous = current
            size = reader.pos - at
            context = contexts[record.start]
            terms, exponent = context.admission, context.capacity.registrations
            counts[start] += 1
            sizes[start] += size
            require(size <= scaled(terms.commit_bytes, exponent)
                    and counts[start] <= scaled(terms.registrations, exponent)
                    and sizes[start] + len(varint(counts[start])) <= scaled(terms.registration_bytes, exponent),
                    "registration group limit")
            if collect:
                records.append(record)
            del record
    return tuple(records)


def preflight_declaration(declared, profile, anchor_height, limits, check_growing_prefix=None):
    """Check the anchor-relative declaration and optionally price registration growth."""
    require(declared.height == anchor_height, "declaration anchor")
    changes = declared.changes
    _check_sequence(changes, V2)
    require(not declared.rebase or all(change.tag in PRESERVING for change in changes), "rebase structure")
    require(all(mode in (0, 1) for mode, _, _ in declared.uses), "use mode")
    require(not declared.rebase or declared.uses, "missing rebase destination")
    require(len(changes) + sum(mode for mode, _, _ in declared.uses) <= limits.operations,
            "declared operations")
    new = profile
    for change in changes:
        new = change.transform(new, V2)
        new.bounds
        if check_growing_prefix is not None and change.tag in PRESERVING:
            check_growing_prefix(new)

    uses = []
    destinations, sources = [], []
    for mode, region, expected in declared.uses:
        require(expected == anchor_height and (mode or not declared.rebase), "use anchor or rebase source")
        region.resolve(new)
        require(region.cells() <= limits.cells, "region cells")
        uses.append((mode, region))
        (destinations if mode else sources).append(region)
    empty_allowed = changes and all(change.tag in (RELEASE, ENABLE, CLEAR) for change in changes)
    require(destinations or (empty_allowed and not uses), "missing destination")
    require(len(destinations) + len(changes) <= limits.operations
            and len(uses) <= limits.uses and len(declared.raw) <= limits.declaration
            and sum(region.cells() for region in destinations) <= limits.cells, "declaration limits")
    _disjoint(destinations)
    shapes = {region.lengths for region in destinations}
    require(all(region.lengths in shapes for region in sources), "source shape")
    locks = Locks(new, changes, tuple(uses), declared.rebase, V2)
    return locks, charge_footprint(profile, locks, limits)


def charge_footprint(profile, locks, limits):
    return _charges(profile, locks, None, vars(limits))


def check_intervening(locks, history):
    """Check prior heights since A. Same-height conflicts always use select."""
    for past in history:
        require(not past.changes, "stale structural anchor")
        if not locks.rebase:
            require(not locks.conflicts(past), "stale dependency")
        elif locks.changes:
            for mode, region in past.uses:
                if mode:
                    old_tensor = region.resolve(past.profile)
                    axes = _coordinate_map(past.profile, locks.profile, old_tensor)
                    for _, explicit in locks.uses:
                        if explicit.resolve(locks.profile).name == old_tensor.name:
                            require(not all(_mapped_overlap(axis, old, new)
                                            for axis, old, new in zip(axes, region.axes, explicit.axes, strict=True)),
                                    "neutral rebase overlap")


def _mapped_overlap(axis, old, new):
    lo, hi = old
    lower, upper = new
    if axis is None:
        return max(lo, lower) < min(hi, upper)
    # Neutral embeddings are increasing. Intersection needs one mapped old
    # coordinate per axis, even if the embedded span contains gaps.
    old_coords = range(lo, hi)
    index = bisect_left(old_coords, lower, key=axis.address)
    return index < len(old_coords) and axis.address(old_coords[index]) < upper


def _authority_sizes(rules):
    return dict(authority_bytes=rules.authority_bytes, reveal_bytes=rules.reveal_bytes,
                commit_bytes=rules.commit_bytes, signed_tx_bytes=rules.signed_tx_bytes)


def _counted_size(content):
    return len(content) + len(varint(len(content)))


def _authorize(content, commit, state, height, rules, *, reveal=None):
    account = state.accounts.get(commit.author, Account(0))
    purpose, core = ("commit-sign", commit.core) if reveal is None else ("reveal-sign", reveal.core)
    reader = Reader(content)
    reader.version(V1)
    signer = reader.tag((0, 1, 3))
    sizes = _authority_sizes(rules)
    if reveal is None:
        sizes["commit_overhead"] = len(commit.core) + 1 + sum(
            _counted_size(authority) for authority in (commit.sponsor, commit.risk_auth) if authority is not None)
    if signer == 0:
        verify_authority(blob(content, MAX_U64), commit.author, commit.net, purpose, core,
                         installed=account.auth, policy=commit.policy, **sizes)
        return None, None
    if signer == 1:
        key = commit.author, reader.uint(4)
        reader.tag((0,))
        proof = read_proof(reader)
        reader.finish()
        session = eligible_session(state.accounts, state.sessions, *key, height)
        require(session.permissions & (1 << (48 if reveal is None else 49)), "training session")
        verify_session(session, proof, commit.net, purpose, core, policy=commit.policy)
        return key, None

    require(account.auth is None and commit.payer == commit.author and commit.sponsor is None
            and commit.fee == 0, "training delegate")
    delegate_start = reader.pos
    key_reader = Reader(reader.blob(rules.key_bytes))
    public = read_key(key_reader, hybrid_only=True)
    key_reader.finish()
    counted_delegate = content[delegate_start:reader.pos]
    signature = reader.blob(rules.sig_bytes)
    reader.tag((1,))  # Initial rule present.
    reader.tag((0,))  # Single.
    primary = reader.take(1985)
    require(primary[:1] == b"\0"
            and H("account", b"\0" + primary) == commit.author, "delegate rule")
    validate_rule(b"\0" + primary, **sizes)
    grant = content[:reader.pos]
    verify(primary, signature, commit.net, "training-delegate", commit.domain + commit.author + counted_delegate,
           policy=commit.policy)
    proof = read_proof(reader)
    reader.finish()
    require(len(proof) == 1, "delegate proof")
    verify(public, proof[0], commit.net, purpose, core, policy=commit.policy)
    return None, grant


def _commit_authority(commit, state, height, rules):
    session, delegation = _authorize(commit.auth, commit, state, height, rules)
    require((commit.payer == commit.author) == (commit.sponsor is None), "training sponsor")
    payer = state.accounts.get(commit.payer, Account(0))
    if commit.sponsor is not None:
        verify_authority(blob(commit.sponsor, MAX_U64), commit.payer, commit.net, "commit-pay",
                         commit.core, installed=payer.auth, policy=commit.policy, **_authority_sizes(rules),
                         commit_overhead=len(commit.core) + 1 + _counted_size(commit.auth)
                         + (_counted_size(commit.risk_auth) if commit.risk_auth is not None else 0))
        session = None
    pledge_session = None
    if commit.policy == SAFETY_POLICY:
        author = state.accounts.get(commit.author, Account(0))
        initial = None
        if delegation is not None:
            initial = delegation[-1986:]
        elif author.auth is None:
            reader = Reader(commit.auth)
            reader.version()
            reader.tag((0,))
            reader.tag((1,))
            initial = read_rule(reader)
        sizes = _authority_sizes(rules)
        sizes["commit_overhead"] = (len(commit.core) + 1 + _counted_size(commit.auth)
                                    + (_counted_size(commit.sponsor) if commit.sponsor is not None else 0))
        pledge_session = verify_pledge(commit, state, height, sizes, initial)
    return payer, session, pledge_session, delegation


def _funding(commit, state, height, authorize, rules):
    pledge_key = None
    if authorize is None or commit.policy == SAFETY_POLICY:
        payer, fee_key, pledge_key, _ = _commit_authority(commit, state, height, rules)
    else:
        payer, fee_key = authorize(commit, state, height)
    require(payer.balance >= commit.fee, "registration funds")
    if commit.policy == SAFETY_POLICY:
        require(state.accounts.get(commit.author, Account(0)).balance
                >= commit.deposit + (commit.fee if commit.payer == commit.author else 0), "pledge funds")
    gross = {}
    if fee_key is not None and commit.fee:
        gross[fee_key] = commit.fee
    if pledge_key is not None:
        gross[pledge_key] = gross.get(pledge_key, 0) + commit.deposit
    return payer, {key: state.sessions[key].debit(height, amount) for key, amount in gross.items()}


def _check_terms(commit, context):
    trial, terms = context.trial, context.admission
    require(commit.policy == context.policy, "registration policy")
    require((commit.net, commit.anchor, commit.start, commit.trial, commit.rules, commit.pool)
            == (context.net, context.anchor, trial.a, trial.j, context.rules, context.pool), "registration terms")
    structural = bool(commit.declared.changes)
    free = work_only(trial.a, trial.j, terms)
    require(commit.fee == registration_fee(trial, len(commit.declared.uses), structural, terms), "registration fee")
    if commit.policy == SAFETY_POLICY:
        require(terms.author_pledge is not None and commit.deposit == terms.author_pledge, "pledge principal")
        require(not commit.repair_only or (commit.expected is not None and commit.bounty is None),
                "repair registration terms")
        check_trial_headroom(trial.b, terms.maturity, safety=True)
    bits = terms.stamp_bits + terms.structure_bits * structural + terms.free_bits * free
    require(0 <= bits <= 256 and int.from_bytes(H("commit-stamp", commit.core), "big") >> (256 - bits) == 0,
            "registration stamp")


def enroll(height, records, contexts, state, *, preflight, bounty=None, authorize=None):
    """Enroll a framed list before Tx. Callbacks read the frozen snapshot and do no writes."""
    journal = state.journal.copy() if state.journal is not None else None
    accounts, sessions = (journal.accounts, journal.sessions) if journal else (dict(state.accounts), dict(state.sessions))
    authors = {entry.commit.author for entry in state.live}
    registered, skipped, burned = [], [], 0
    current = replace(state, accounts=MappingProxyType(accounts), sessions=MappingProxyType(sessions), journal=journal)
    for commit in records:
        context = contexts[commit.start]
        commit_limit = scaled(context.admission.commit_bytes, context.capacity.registrations)
        rules = replace(context.admission, commit_bytes=commit_limit)
        try:
            _check_terms(commit, context)
            _funding(commit, context.snapshot, context.trial.a, authorize, rules)
            if commit.bounty is not None:
                require(bounty is not None and bounty(context.snapshot, commit.bounty, context.trial.b),
                        "registration bounty")
            locks = preflight(commit.declared, context)
            require(commit.author not in authors, "live turn")
            payer, debited_sessions = _funding(commit, current, height, authorize, rules)
            if commit.policy == SAFETY_POLICY:
                require(journal is not None and journal.safety_terms is not None
                        and journal.safety_terms.author_pledge == commit.deposit, "pledge journal")
        except ValueError as error:
            skipped.append((commit.id, str(error)))
            continue
        if commit.fee:
            accounts[commit.payer] = replace(payer, balance=payer.balance - commit.fee)
            if journal is not None:
                journal._safety_touched.add((1, commit.payer))
        sessions.update(debited_sessions)
        if commit.policy == SAFETY_POLICY:
            journal._hold_pledge(commit.id, commit.author, context.trial.b, commit.deposit)
        entry = Registered(commit, height, context.trial.b, locks)
        registered.append(entry)
        authors.add(commit.author)
        burned += commit.fee
        require(burned <= MAX_U128, "registration burn overflow")
    final = replace(current, live=tuple(state.live) + tuple(registered))
    if journal is not None:
        state.journal._apply_safety(journal, burned)
        final = replace(final, journal=state.journal)
    return RegistrationResult(final, tuple(registered), tuple(skipped), burned)


def finish_registrations(state, height, accepted=(), *, transition=False):
    """Release turns after settlement and return the expired unsuccessful entries."""
    live, forfeits = [], []
    landed = set(accepted)
    require(not transition or not landed, "transition improvement")
    expiring = set()
    for entry in state.live:
        if transition or entry.deadline == height:
            expiring.add(entry.commit.id)
            if entry.commit.id not in landed:
                forfeits.append(entry)
        else:
            require(entry.deadline > height, "unexpired registration index")
            live.append(entry)
    require(landed <= expiring, "accepted registration expiry")
    return replace(state, live=tuple(live)), tuple(forfeits)


def priority(entry, seed):
    commit = entry.commit
    core_id = commit.core_id
    key = H("registration-order", training_version(commit.policy) + commit.net + commit.anchor
            + u64(commit.trial) + _hashes(seed, core_id))
    return entry.height, key, core_id


@dataclass(frozen=True)
class PayloadIdentity:
    digest: bytes
    length: int

    @classmethod
    def from_parts(cls, parts):
        state = blake3(derive_key_context="nacre/v1/edit-payload")
        length = 0
        for part in parts:
            length += len(part)
            require(length <= MAX_U64, "opening length")
            state.update(part)
        return cls(state.digest(), length)


def check_opening(reveal, entry, improvement_draw, derived_draw, payload, declaration,
                  authority, height, *, signal_mask=0, rules=AdmissionRules()):
    """Check identity, bytes and current pre-Tx authority. Charge no second fee."""
    commit = entry.commit
    require(height == entry.deadline, "opening height")
    require(reveal.policy == commit.policy, "opening policy")
    require((reveal.net, reveal.anchor, reveal.start, reveal.trial, reveal.commit, reveal.author)
            == (commit.net, commit.anchor, commit.start, commit.trial, commit.id, commit.author), "opening commitment")
    require(reveal.draw == improvement_draw == derived_draw, "changed draw")
    identity = payload if isinstance(payload, PayloadIdentity) else PayloadIdentity.from_parts((payload,))
    require(reveal.payload == identity.digest and reveal.length == identity.length
            and commit.hidden == hide_payload(commit.net, commit.anchor, commit.start, commit.trial,
                                              commit.author, reveal.salt, reveal.payload, policy=commit.policy)
            and declaration == commit.declared.raw, "opening payload")
    require(not reveal.signals & ~signal_mask, "training signals")
    _, _, _, grant = _commit_authority(commit, authority, height, rules)
    if commit.policy == SAFETY_POLICY:
        require(authority.journal is not None, "pledge journal")
        authority.journal.check_pledge(commit.id, commit.author, height, commit.deposit)
    _, reveal_grant = _authorize(reveal.auth, commit, authority, height, rules, reveal=reveal)
    require(grant == reveal_grant, "changed delegation")


def select(entries, selected, seed, root_id, context, slots, parent_model, *, live, last_structure, through=None,
           limits=None):
    """Validate the listed order and parents before applying any selected edit.

    A bounded sibling filing supplies through, authenticating the root on
    all listed IDs while checking only the required prefix's eligibility.
    """
    if selected is None:
        require(root_id is None and through is None, "absent improvement root")
        return ()
    selected = tuple(selected)
    require(0 < len(selected) and root_id == root(selected), "registration root")
    require(len(selected) <= slots, "slot count")
    if through is not None:
        require(1 <= through <= len(selected), "filing prefix")
    terms, exponent = context.admission, context.capacity.registrations
    require(context.trial.anchor_height >= last_structure, "stale structural anchor")
    ordered = sorted((entry for entry in entries if entry.commit.start == context.trial.a),
                     key=lambda entry: priority(entry, seed))
    lookup = {entry.commit.id: (i, entry) for i, entry in enumerate(ordered)}
    prefix = selected if through is None else selected[:through]
    require(len(selected) <= scaled(terms.winners, exponent), "accepted count")
    effective = live.for_landing(context.capacity)
    limits = edit_limits(effective, context.capacity_rules) if limits is None else limits
    result, authors, prior, reserved = [], set(), -1, Usage()
    for i, digest in enumerate(prefix):
        index, entry = lookup.get(digest, (-1, None))
        require(index > prior, "registration subsequence")
        require(entry.commit.author not in authors, "accepted author")
        check_expected_landing(entry.commit.expected, i, parent_model)
        require(not any(entry.locks.conflicts(other.locks) for other in result), "accepted conflict")
        destinations = [region for mode, region in entry.locks.uses if mode]
        reserved = reserved.add(Usage(operations=len(entry.locks.changes) + len(destinations),
                                      uses=len(entry.commit.declared.uses),
                                      declaration=len(entry.commit.declared.raw),
                                      cells=sum(region.cells() for region in destinations)), limits)
        result.append(entry)
        authors.add(entry.commit.author)
        prior = index
    return tuple(result)


@dataclass(frozen=True)
class Usage:
    payload: int = 0
    operations: int = 0
    uses: int = 0
    declaration: int = 0
    cells: int = 0
    values: int = 0
    rank: int = 0
    products: int = 0
    structural: int = 0
    positions: int = 0
    raw: int = 0
    source_cells: int = 0

    def remaining(self, limits):
        return replace(limits, **{name: getattr(limits, name) - getattr(self, name)
                                  for name in vars(limits) if name != "rank"})

    def add(self, charge, limits):
        """Check each edit and the accepted sum; rank and source size use maxima."""
        totals = {}
        for field in fields(self):
            name = field.name
            old, new = getattr(self, name), getattr(charge, name)
            limit = limits.cells if name == "source_cells" else getattr(limits, name)
            total = max(old, new) if name in ("rank", "source_cells") else old + new
            require(0 <= new <= limit and total <= limit, f"accepted {name}")
            totals[name] = total
        return Usage(**totals)


@dataclass(frozen=True)
class MigrationOutcome:
    worst_panel: int
    service: int
    shortest_field: int
    framing_fits: bool
    limits: EditLimits
    score_budget: int


@dataclass(frozen=True)
class MigrationCharge:
    work: int
    reserves: tuple


def check_migration(stage, stage_limits, diff, measured_panels, outcomes, *,
                    historical_service, unbonded_budget=300000000000000,
                    rules=CapacityRules()):
    """Check verified mapping-0 staging and both possible measured outcomes."""
    if stage is None:
        raise MissingTrialData("missing migration staging")
    require(len(stage) == len(stage_limits) == 3 and
            all(0 <= n <= limit for n, limit in zip(stage, stage_limits)), "migration staging")
    positions, raw = diff
    one = edit_limits(Capacity(), rules)
    require(0 <= positions <= one.positions and 0 <= raw <= one.raw, "migration footprint")
    require(len(measured_panels) == len(outcomes) == 2 and min(measured_panels) > 0
            and historical_service >= 0, "migration panels")
    work, _ = work_charge(measured_panels, positions)
    require(work <= unbonded_budget, "migration job work")
    reserves = []
    for outcome in outcomes:
        panel, service, shortest = outcome.worst_panel, outcome.service, outcome.shortest_field
        limits = outcome.limits
        require(panel > 0 and service >= 0 and shortest > 0 and outcome.framing_fits
                and positions + 1 <= limits.positions and raw + 2 * shortest <= limits.raw
                and limits.payload >= 76, "migration forward representation")
        reserve = work + keep(panel, max(historical_service, service))
        require(reserve <= outcome.score_budget, "migration forward work")
        reserves.append(reserve)
    return MigrationCharge(work, tuple(reserves))


def check_regular_one_unit(charge, work, framing_and_forward_fit, unbonded_budget, rules=CapacityRules()):
    """Repeat the edit checks, using framing and forward results from the one-unit replay."""
    require(framing_and_forward_fit and 0 <= work <= unbonded_budget, "keyless comparison")
    return Usage().add(charge, edit_limits(Capacity(), rules))
