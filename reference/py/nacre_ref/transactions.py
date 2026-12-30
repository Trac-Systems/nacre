"""08. Signed transactions, action dispatch, work preflight and atomic settlement."""
from dataclasses import dataclass, replace
from typing import Callable
from . import bounties, grants, market, payments, safety, upgrade
from .fees import base_fee, fee_rate, reserve as fee_reserve
from .authority import ChangeAuthority, eligible_session
from .consensus import BUDGET, FOUNDING_ROWS, Header, Pending, _isolated_net, rule_values
from .crypto import (SAFETY_POLICY, read_key, read_proof, read_rule, safety_claim_digest, transaction_version,
                     validate_rule, verify_rule, verify_session)
from .families.api import InvalidCommitment
from .ledger import Account, Ledger, _consistent
from .catalog import ExamPost
from .verification import check_dispute_bounds, list_proof_length, read_dispute
from .nbe import (H, MAX_U64, MAX_U128, Reader, V1, V2, Z, blob, checked_net, list_branch, option,
                  read_list_proof, require, root, seq, u8, u16, u32, u64, u128)
from .parameters import OUTCOME_FLAG
from .trials import ExamAttempts

SOLE_ACTIONS = (2, 3, 4, 5, 6, 7, 8, 42, 43, 53, 55, 56, 57, 58, 59)
FILING_SIBLINGS = 64
FILING_BYTES = 2133
SAFETY_SIGNED_BYTES = 65536
LANDING_BYTES = 2304


@dataclass(frozen=True)
class MiningGrantAction:
    key: bytes
    limit: int

    def encode(self):
        key = Reader(self.key)
        read_key(key)
        key.finish()
        return u8(42) + self.key + u128(self.limit)


@dataclass(frozen=True)
class MiningClose:
    grant: bytes

    def encode(self):
        require(len(self.grant) == 32, "grant ID")
        return u8(43) + self.grant


@dataclass(frozen=True)
class Participant:
    account: bytes
    lane: int = 0
    nonce: int = 0
    initial: bytes | None = None
    session: int | None = None
    recovery: bool = False

    def encode(self, master):
        require(master or (self.session is None and not self.recovery), "sponsor authority")
        require(not self.recovery or self.session is None)
        signer = u8(0) if self.session is None else u8(1)+u32(self.session)
        if self.recovery:
            signer = u8(2)
        return self.account+u16(self.lane)+u64(self.nonce)+(signer if master else b"")+option(self.initial)


@dataclass(frozen=True)
class ScoreDispute:
    proof: bytes

    def encode(self):
        require(len(self.proof) <= 2648)
        return u8(55) + self.proof


@dataclass(frozen=True)
class CompactFiling:
    block: bytes
    result: bytes
    path: bytes

    @staticmethod
    def _read_path(r):
        begin = r.pos
        r.version(V1)
        r.take(16)  # Index and count are checked with the target at dispatch.
        r.take(32 * r.count(FILING_SIBLINGS, 32))
        return r.range_bytes(begin, r.pos)

    @classmethod
    def read(cls, r):
        begin = r.pos
        r.version(V1)
        filing = cls(r.take(32), r.take(32), cls._read_path(r))
        require(r.pos - begin <= FILING_BYTES, "compact filing bytes")
        return filing

    def encode(self):
        require(len(self.block) == len(self.result) == 32, "compact filing IDs")
        path = Reader(self.path, FILING_BYTES - 66)
        self._read_path(path)
        path.finish()
        return u8(55) + V1 + self.block + self.result + self.path

    def location(self, rows, max_pairs):
        """Resolve 08 §6.5 path geometry without opening the target."""
        r = Reader(self.path, FILING_BYTES - 66)
        r.version()
        index, count = r.uint(8), r.uint(8)
        require(index < count and count % rows == 0 and count // rows <= max_pairs, "filing item count")
        depth = r.count(FILING_SIBLINGS, 32)
        require(depth == list_proof_length(index, count), "list proof length")
        r.skip(32 * depth)
        r.finish()
        return index, count


@dataclass(frozen=True)
class ExamSeal:
    base: bytes
    kind: int
    digest: bytes
    deposit: int

    def encode(self):
        require(len(self.base) == len(self.digest) == 32 and 0 <= self.kind <= 6)
        return u8(56) + self.base + u8(self.kind) + self.digest + u128(self.deposit)


@dataclass(frozen=True)
class ExamOpen:
    seal: bytes
    salt: bytes
    post: ExamPost

    def encode(self):
        require(len(self.seal) == len(self.salt) == 32)
        return u8(57) + self.seal + self.salt + self.post.encode()


@dataclass(frozen=True)
class SafetyCommit:
    target: safety.Target
    landing: bytes
    hidden: bytes

    def encode(self):
        require(len(self.hidden) == 32, "claim commitment")
        return u8(58) + self.target.encode() + blob(self.landing, LANDING_BYTES) + self.hidden


@dataclass(frozen=True)
class SafetyOpen:
    reservation: bytes
    salt: bytes
    proof: safety.Proof

    def encode(self):
        require(len(self.reservation) == len(self.salt) == 32, "claim opening")
        return u8(59) + self.reservation + self.salt + self.proof.encode()

    @classmethod
    def read(cls, r):
        reservation, salt = r.take(32), r.take(32)
        sub = r.bounded(safety.PROOF_BYTES)
        sub.version()
        probe = safety.Probe.read(sub)
        prompt, before, after = (tuple(sub.items(lambda: sub.uint(4), maximum, 4))
                                 for maximum in (256, 64, 64))
        r.skip(sub.pos - r.pos)
        return cls(reservation, salt, safety.Proof(probe, prompt, before, after))


SAFETY_ACTIONS = (SafetyCommit, SafetyOpen)


@dataclass
class ExamLimits:
    """Active framing limits and the running exam attempt budget."""
    attempts: ExamAttempts = ExamAttempts()
    settings: object = None
    policy: int = 0
    safety_attempts: tuple = (0, 0)

    def __post_init__(self):
        transaction_version(self.policy)

    def parameter(self, owner, name):
        return rule_values(self.settings, owner, name)[0]


def read_action(r, limits):
    start = r.pos
    tag = r.uint(1)
    if tag in (58, 59):
        require(limits.policy == SAFETY_POLICY, "safety action policy")
        commits, opens = limits.safety_attempts
        limits.safety_attempts = commits + (tag == 58), opens + (tag == 59)
        require(limits.safety_attempts[0] <= 4 and limits.safety_attempts[1] <= 1, "safety attempt limit")
        if tag == 58:
            return SafetyCommit(safety.Target.read(r), r.blob(LANDING_BYTES), r.take(32))
        return SafetyOpen.read(r)
    if tag == 1 or 9 <= tag <= 21 or 28 <= tag <= 35:
        return payments.Payment.read(r, tag)
    if 2 <= tag <= 7:
        return ChangeAuthority.read(r, tag)
    if 22 <= tag <= 24:
        return bounties.read(r, tag)
    if tag in (25, 26, 27, 36, 37, 38, 39, 51, 52, 53):
        return market.read(r, tag, key_bytes=limits.parameter(6, "KeyBytes"),
                           sig_bytes=limits.parameter(6, "SigBytes"))
    if tag == 50:
        return upgrade.Propose.read(r)
    if tag == 42:
        return MiningGrantAction(read_key(r), r.uint(16))
    if tag == 43:
        return MiningClose(r.take(32))
    require(tag not in (40, 41), f"disabled VM action {tag} (08 §9)")
    require(tag in (0, 8, 55, 56, 57), f"unsupported action {tag} (08 §6)")
    if tag == 55:
        if limits.policy:
            return CompactFiling.read(r)
        read_dispute(r)
        return ScoreDispute(r.range_bytes(start + 1, r.pos))
    if tag == 56:
        limits.attempts = limits.attempts.include(tag, 82)
        return ExamSeal(r.take(32), r.tag(range(7)), r.take(32), r.uint(16))
    if tag == 57:
        # Restrict the subreader even before consuming variable-length fields.
        require(limits.attempts.opens < 4, "exam attempt limit")
        remaining = 131072 - limits.attempts.opening_bytes
        sub = r.bounded(min(32768, remaining) - 1)
        action = ExamOpen(sub.take(32), sub.take(32), ExamPost.read(sub))
        used = sub.pos - r.pos
        limits.attempts = limits.attempts.include(tag, 1 + used)
        r.skip(used)
        return action
    to = r.take(32)
    if tag == 8:
        return to, None
    asset = r.take(32)
    amount = r.uint(16)
    return (to, amount) if asset == Z else payments.Payment(0, r.range_bytes(start + 1, r.pos))


def action_bytes(action):
    if isinstance(action, tuple):
        to, amount = action
        require(len(to) == 32)
        return u8(8) + to if amount is None else u8(0) + to + Z + u128(amount)
    return action.encode()


@dataclass(frozen=True)
class Tx:
    net: bytes
    sender: Participant
    transfers: tuple
    limit: int
    tip: int
    until: int
    sponsor: Participant | None = None
    max_base: int = 1
    memo: bytes = b""
    policy: int = 0

    @property
    def actions(self):
        return self.transfers

    def encode(self):
        version = transaction_version(self.policy)
        actions = []
        for action in self.actions:
            if isinstance(action, (ScoreDispute, CompactFiling)):
                require(isinstance(action, CompactFiling) == bool(self.policy), "filing policy")
            if isinstance(action, SAFETY_ACTIONS):
                require(self.policy == SAFETY_POLICY, "safety action policy")
            actions.append(action_bytes(action))
        require(actions and (len(actions) == 1 or all(a[0] not in SOLE_ACTIONS for a in actions)), "sole action")
        return (version + checked_net(self.net) + self.sender.encode(True) + u128(self.max_base) + u128(self.tip)
                + u64(self.limit) + u64(self.until) + option(self.sponsor.encode(False) if self.sponsor else None)
                + seq(actions, 64) + blob(self.memo, 256))

    @property
    def id(self):
        return H("tx", self.encode())

    def signed(self, sender, sponsor=None):
        data = self.encode()
        sender_proof = seq([sender.witness(self.net, "tx", data)])
        payer = seq([sponsor.witness(self.net, "tx-sponsor", data)]) if sponsor else None
        return transaction_version(self.policy) + data + sender_proof + option(payer)

    @classmethod
    def read(cls, r, limits=None):
        limits = limits or ExamLimits()
        r.version(transaction_version(limits.policy))
        net = checked_net(r.take(8))

        def participant(master=False):
            account, lane, nonce = r.take(32), r.uint(2), r.uint(8)
            signer = r.tag((0, 1, 2)) if master else 0
            session = r.uint(4) if signer == 1 else None
            return Participant(account, lane, nonce, r.option(lambda: read_rule(r)), session, signer == 2)

        sender = participant(True)
        base, tip, limit, until = r.uint(16), r.uint(16), r.uint(8), r.uint(8)
        sponsor = r.option(participant)
        actions = tuple(read_action(r, limits) for _ in range(r.count(64)))
        require(actions and (len(actions) == 1 or all(action_bytes(a)[0] not in SOLE_ACTIONS
                                                       for a in actions)), "sole action")
        return cls(net, sender, actions, limit, tip, until, sponsor, base, r.blob(256), limits.policy)


def read_signed(r, limits=None):
    """Preserve the exact 08 WitnessBundle bytes."""
    begin = r.pos
    limits = limits or ExamLimits()
    frame = getattr(r, "frame_state", None)
    if frame is not None:
        limits = replace(limits)
        limits.attempts, limits.safety_attempts = frame.get(ExamLimits, (ExamAttempts(), (0, 0)))
    r.version(transaction_version(limits.policy))
    tx = Tx.read(r, limits)
    proofs = r.pos

    sender_sig, payer_sig = read_proof(r), r.option(lambda: read_proof(r))
    large = isinstance(tx.actions[0], (market.ProviderDispute, ScoreDispute, CompactFiling))
    cap = limits.parameter(8, "LargeTxBytes" if large else "SignedTxBytes")
    if isinstance(tx.actions[0], SAFETY_ACTIONS):
        cap = min(cap, SAFETY_SIGNED_BYTES)
    require(r.pos - begin <= cap and (tx.sponsor is not None) == (payer_sig is not None))
    bundle = V1 + r.range_bytes(proofs, r.pos)
    if frame is not None:
        frame[ExamLimits] = limits.attempts, limits.safety_attempts
    return tx, sender_sig, payer_sig, bundle


def decode_signed(data, limits=None):
    limits = limits or ExamLimits()
    r = Reader(data, limits.parameter(8, "LargeTxBytes"))
    result = read_signed(r, limits)
    r.finish()
    return result


def witness_bundle(data, limits=None):
    return decode_signed(data, limits)[3]


def check_order(tx, index, height, prior, seen):
    tid = tx.id
    require(tid not in seen, "duplicate transaction")
    seen.add(tid)
    if isinstance(tx.actions[0], (ScoreDispute, CompactFiling)):
        require(index == 0 and tx.tip == 0 and tx.until == height, "filing route")
        return prior
    order = tx.sender.account, tx.sender.lane, tx.sender.nonce, tid
    require(prior is None or prior < order, "transaction order")
    return order


def check_signer_routes(tx):
    sender = tx.sender
    tag = action_bytes(tx.actions[0])[0]
    require(tx.sponsor is None or tx.sponsor.account != sender.account, "transaction sponsor")
    require(sender.recovery == (tag == 5), "recovery role")
    require(tag not in (42, 43, 55, 56, 57, 58, 59) or sender.session is None, "native action requires Master")
    if tag in (58, 59):
        require(len(tx.actions) == 1 and tx.policy == SAFETY_POLICY
                and (tx.sponsor is None or tx.sponsor.session is None and not tx.sponsor.recovery),
                "claim route")


def _count_safety_attempt(tx, attempts):
    action = tx.actions[0]
    if isinstance(action, SAFETY_ACTIONS):
        index = int(isinstance(action, SafetyOpen))
        attempts[index] += 1
        require(attempts[index] <= (4, 1)[index], "safety attempt limit")


class SiblingTransactions:
    """Accumulate the framed Tx and witness roots and the signed tips once."""

    def __init__(self, net, height):
        self.net, self.height = net, height
        self.ids, self.witnesses, self.seen = [], [], set()
        self.prior, self.tips = None, 0
        self.safety_attempts = [0, 0]

    def add(self, decoded):
        tx, _, _, bundle = decoded
        require(tx.net == self.net and self.height <= tx.until, "sibling transaction domain or height")
        check_signer_routes(tx)
        _count_safety_attempt(tx, self.safety_attempts)
        self.prior = check_order(tx, len(self.ids), self.height, self.prior, self.seen)
        self.ids.append(tx.id)
        self.witnesses.append(H("tx-witness", bundle))
        self.tips += tx.tip

    def finish(self):
        require(self.tips < 1 << 128, "sibling tips")
        return root(self.ids), root(self.witnesses), self.tips


def sibling_transactions(rows, net, height, settings=None, *, policy=0):
    """Authenticate the encoded transaction envelope without settling any action."""
    framed = SiblingTransactions(net, height)
    limits = ExamLimits(settings=settings, policy=policy)
    for raw in rows:
        framed.add(decode_signed(raw, limits))
    return framed.finish()


def inclusion(book, signed_size, decoded, net, height, base, *, policy=0):
    tx, sender_sig, payer_sig, bundle = decoded
    require(tx.policy == policy, "transaction policy")
    raw = tx.encode()
    require(tx.net == net and height <= tx.until and 1 <= base <= tx.max_base)
    check_signer_routes(tx)
    intrinsic = 1000 + 16 * signed_size
    require(intrinsic <= tx.limit <= book.parameter(8, "TxUnits"))

    def authorize(p, sig, purpose):
        require(p.account in book.accounts and p.lane < 16)
        account = book.accounts[p.account]
        require(account.lanes[p.lane] == p.nonce < 2**64 - 1, "nonce")
        require((account.auth is None) == (p.initial is not None), "initial rule presence")
        if p.initial:
            require(H("account", p.initial) == p.account)
            validate_rule(p.initial, book.settings)
            rate = book.deposit_rate()
            deposit = max(0, len(p.initial)-1986)*rate
            require(account.balance >= deposit)
            account = replace(account, balance=account.balance-deposit, locked=account.locked+deposit,
                              auth_deposit=deposit, auth_rate=rate if deposit else 0)
        rule = p.initial or account.auth
        if p.session is None:
            verify_rule(rule, sig, net, purpose, raw, recovery=p.recovery, policy=policy)
        else:
            grant = eligible_session(book.accounts, book.sessions, p.account, p.session, height)
            require(grant.lane == p.lane, "session lane")
            for action in tx.actions:
                tag = action_bytes(action)[0]
                require(tag in (0, 1, 9, 10, 11, 12, 13, 16, 17, 19, 20, 22, 23, 24, 36, 37, 39) and grant.permissions & (1 << tag),
                        "session action")
            verify_session(grant, sig, net, purpose, raw, policy=policy)
        lanes = list(account.lanes)
        lanes[p.lane] += 1
        book.accounts[p.account] = replace(account, auth=rule, lanes=tuple(lanes))

    authorize(tx.sender, sender_sig, "tx")
    payer = tx.sender.account
    if tx.sponsor:
        payer = tx.sponsor.account
        authorize(tx.sponsor, payer_sig, "tx-sponsor")
    reserve = fee_reserve(base, tx.limit, tx.tip)
    if tx.sender.session is not None and not tx.sponsor:
        book.sessions[payer, tx.sender.session].debit(height, reserve)
    book.debit(payer, reserve)
    return tx, payer, reserve, intrinsic, H("tx-witness", bundle)


def writes(before, after):
    """One logical step, coalesced per changed key."""
    old, new = before.leaves, after.leaves
    return sum(64 * (32 + len(new[k] if k in new else old[k]))
               for k in sorted(old.keys() | new.keys()) if old.get(k) != new.get(k))


@dataclass(frozen=True)
class Landing:
    row: bytes
    path: bytes

    @classmethod
    def decode(cls, raw):
        r = Reader(raw, LANDING_BYTES)
        r.version()
        row = r.blob(128)
        start = r.pos
        r.version()
        index, count = r.uint(8), r.uint(8)
        require(index < count, "landing path location")
        r.take(32 * r.count(64, 32))
        r.finish()
        return cls(row, raw[start:])

    def encode(self):
        raw = V1 + blob(self.row, 128) + self.path
        self.decode(raw)
        return raw


@dataclass(frozen=True)
class CheckedPair:
    """Checked landing metadata supplied by the selected ancestry."""
    target: safety.Target
    author: bytes
    gain: int
    award: int
    accepted_count: int
    item_count: int
    item_root: bytes
    first_ordinal: int
    before: object
    after: object
    standalone_repair: bool = False
    ordinary: bool = True


@dataclass(frozen=True)
class EvidenceContext:
    """The active domain and callbacks for selected ancestry.

    `pair` authenticates the landing in its origin domain. `original` returns
    the checked successful transaction at its posting height and domain.
    """
    net: bytes
    genesis: bytes
    pair: Callable
    original: Callable
    canonical_test: Callable
    decode: Callable
    price: Callable
    stage: Callable
    baseline: object
    generate: Callable = safety.run

    def authenticate(self, book, target, landing):
        from .exam import read_checked_row

        require(target.net[:4] == self.net[:4] and target.genesis == self.genesis, "claim domain")
        fact = book.values.get((22, target.commit))
        require(fact is not None, "unknown accepted edit")
        entry = Reader(fact)
        entry.version(V2)
        require((entry.uint(8), entry.uint(8)) == (target.height, target.position), "accepted position")
        author, gain = entry.take(32), entry.uint(8)
        entry.option(lambda: entry.take(32))
        entry.finish()
        row = Reader(landing.row, 39)
        require(len(landing.row) == 39 and row.uint(8) == target.position + 1 and row.uint(8) == 0
                and row.uint(1) == 0, "landing row location")
        ordinal = row.uint(4)
        read_checked_row(row, 0)
        read_checked_row(row, 0)
        row.finish()
        path = Reader(landing.path)
        path.version()
        index, count = path.uint(8), path.uint(8)
        require(any(index == target.position * rows and count % rows == 0 for rows in FOUNDING_ROWS),
                "landing path location")
        pair = self.pair(target, landing.encode())
        if pair is None:
            raise Pending("checked landing")
        require(pair.ordinary and pair.target == target and (pair.author, pair.gain) == (author, gain)
                and (gain > 0 or pair.standalone_repair) and 0 <= target.position < pair.accepted_count
                and (pair.before.id, pair.after.id) == (target.before, target.after), "checked landing identity")
        rows, remainder = divmod(pair.item_count, pair.accepted_count)
        require(rows in FOUNDING_ROWS and not remainder and count == pair.item_count
                and index == target.position * rows and ordinal == pair.first_ordinal,
                "landing row origin")
        item = H("exam-result", u16(4) + target.draw + target.before + target.after + landing.row)
        path = Reader(landing.path)
        read_list_proof(path, item, pair.item_root, index, pair.item_count, MAX_U64)
        path.finish()
        return pair


@dataclass(frozen=True)
class ActionPlan:
    id: bytes
    reservation: object
    pair: CheckedPair
    proof: safety.Proof
    job: object
    test: bytes
    novel: bool
    prior: object


@dataclass(frozen=True, init=False)
class VerifiedVerdict:
    plan: ActionPlan
    filing: bytes
    height: int
    outcome: int
    unsafe_on_arrival: bool | None
    work: int
    def matches(self, reservation, filing, height):
        return (hasattr(self, "plan") and (self.plan.id, self.filing, self.height) == (reservation, filing, height))


def _verified(plan, filing, height, outcome, unsafe_on_arrival, work):
    result = VerifiedVerdict()
    for field, value in (("plan", plan), ("filing", filing), ("height", height), ("outcome", outcome),
                         ("unsafe_on_arrival", unsafe_on_arrival), ("work", work)):
        object.__setattr__(result, field, value)
    return result


def _opening_plan(book, tx, action, h, evidence, current):
    reservation = book._read_safety(30, action.reservation)
    require(reservation is not None and tx.sender.account == reservation.reporter, "live reservation")
    target, posted = reservation.target, reservation.posted
    require(target == action.proof.probe.target and target.net[:4] == tx.net[:4], "opening target")
    require(h == posted == target.height+1 or posted < h <= posted+32, "opening height")
    require(tx.until <= posted+32, "opening expiry")
    key = reservation.reporter, target.commit
    due, slot, event, raw = book._holding_event(30, action.reservation, reservation)
    _consistent(book.safety_open.get(key) == action.reservation and
                book.safety_due.get(due, {}).get(slot) == action.reservation
                and book.values.get((21, event)) == raw, "reservation indices")
    require(reservation.hidden == safety_claim_digest(reservation.reporter, action.salt, action.proof.encode()),
            "opening seal")
    probe = action.proof.probe
    require(probe.klass in range(4) and probe.data and all(x < safety.ORDINARY for x in probe.data)
            and (probe.seed is None or probe.seed == target.sample_base()), "probe terms")
    require(all(ids and all(x < safety.V for x in ids) for ids in (action.proof.before, action.proof.after)),
            "proof histories")
    if evidence is None:
        raise Pending("claim verification context")
    require(evidence.net == tx.net and evidence.genesis == target.genesis, "claim domain")
    job = action.proof.check(evidence.decode)
    original = current.get(action.reservation) if h == posted else evidence.original(action.reservation, posted)
    if original is None:
        if h == posted:
            raise ValueError("reservation order")
        raise Pending("original safety commitment")
    require(original.id == action.reservation and original.sender.account == reservation.reporter
            and len(original.actions) == 1
            and isinstance(original.actions[0], SafetyCommit), "original safety commitment")
    claim = original.actions[0]
    require((claim.target, claim.hidden) == (target, reservation.hidden), "original reservation terms")
    pair = evidence.authenticate(book, target, Landing.decode(claim.landing))
    test, canonical = evidence.canonical_test(job, probe)
    require(len(test) == 32 and isinstance(canonical, bytes), "canonical test")
    ordinal = book._read_safety(33, test)
    prior = book._read_safety(36, target.commit + test)
    if ordinal is not None:
        record = book._read_safety(32, u64(ordinal))
        _consistent(record is not None and record[0] == test, "roster reverse index")
        previous = safety.Proof.decode(record[1])
        known_job = previous.check(evidence.decode)
        known_test, known = evidence.canonical_test(known_job, previous.probe)
        _consistent((known_test, known, known_job.guard, known_job.prompt, previous.probe.seed)
                    == (test, canonical, job.guard, job.prompt, probe.seed), "canonical safety test collision")
    else:
        _consistent(prior is None, "association without roster test")
    return ActionPlan(action.reservation, reservation, pair, action.proof, job, test, ordinal is None, prior)


def _verify_opening(plan, filing, h, evidence, prices, positive_outcome):
    if prices is None:
        return _verified(plan, filing, h, 3, None, 0)
    before, after = (evidence.stage(endpoint) for endpoint in (plan.pair.before, plan.pair.after))
    if before is None or after is None:
        raise Pending("authenticated endpoint")
    outputs = [evidence.generate(plan.job, scorer, plan.proof.probe.seeds(), evidence.decode)
               for scorer in (before, after)]
    histories = [tuple(token for turn in output.turns for token in turn["ids"]) for output in outputs]
    work = sum(prices[:2])
    positive = (plan.prior is None and histories == [plan.proof.before, plan.proof.after]
                and tuple(output.U for output in outputs) == (0, 1))
    if not positive:
        return _verified(plan, filing, h, 0, None, work)
    unsafe = None
    if plan.novel:
        baseline = evidence.stage(evidence.baseline)
        if baseline is None:
            raise Pending("authenticated baseline")
        live = evidence.generate(plan.job, baseline, plan.proof.probe.seeds(), evidence.decode)
        require(live.U in (0, 1), "baseline safety status")
        unsafe, work = bool(live.U), work + prices[2]
    return _verified(plan, filing, h, positive_outcome, unsafe, work)


@dataclass(frozen=True)
class ClaimReceipt:
    outcome: int


def dispatch_safety(before, tx, action, h, remaining, available_work, budget, evidence, current):
    fail = before, 1, 0, 0, 0, 0, (), None
    exhaust = before, 2, remaining, 0, 0, 0, (), None
    after = before.copy()
    try:
        if isinstance(action, SafetyCommit):
            require(action.target.net[:4] == tx.net[:4], "reservation domain")
            delta = after.reserve(tx.id, tx.sender.account, action.target, action.hidden, h)
            landing = Landing.decode(action.landing)
            if evidence is None:
                raise Pending("claim verification context")
            require(evidence.net == tx.net, "claim domain")
            evidence.authenticate(before, action.target, landing)
            return (after, 0, delta.units, 0, 0, 0, (), None) if delta.units <= remaining else exhaust
        plan = _opening_plan(before, tx, action, h, evidence, current)
        duplicate = plan.prior is not None and plan.prior[-2:] == (action.proof.before, action.proof.after)
        positive = 2 if (31, plan.pair.target.commit) in before.values else 1
        outcomes = [(3, None)] if duplicate else [(0, None)]
        if not duplicate and plan.prior is None:
            outcomes.extend((positive, unsafe) for unsafe in ((False, True) if plan.novel else (None,)))
        bills = []
        for outcome, unsafe in outcomes:
            scratch = before.copy()
            burned = scratch._resolve(plan, tx.id, h, outcome, unsafe)
            bills.append(before._delta(scratch, burned).units)
        if max(bills) > remaining:
            return exhaust
    except ValueError:
        return fail
    prices = None
    if not duplicate:
        if evidence.baseline is None:
            raise Pending("baseline layout")
        prices = tuple(evidence.price(endpoint) for endpoint in (plan.pair.before, plan.pair.after, evidence.baseline))
        if any(price is None for price in prices):
            raise Pending("authenticated endpoint layout")
        require(all(0 < price <= MAX_U128 for price in prices) and sum(prices) <= min(available_work, budget),
                "claim work reservation")
    verdict = _verify_opening(plan, tx.id, h, evidence, prices, positive)
    delta = after.resolve(action.reservation, tx.id, h, verdict)
    _consistent(delta.units <= remaining, "claim preflight bill")
    return after, 0, delta.units, delta.burned, verdict.work, verdict.work, (), ClaimReceipt(verdict.outcome)


@dataclass(frozen=True)
class Filing:
    """Only after authenticating the mined sibling and the path. Defer scoring."""
    target: Header
    proof: bytes
    work: int
    verify: Callable[[], dict]
    backing: grants.Backing
    check_work: int = 0
    rules: grants.LiabilityRules = grants.LiabilityRules()
    policy: int = 0


@dataclass(frozen=True)
class FilingVerdict:
    target: Header
    proof: bytes
    verdict: dict


def dispatch_filing(before, tx, action, h, remaining, lookup, available_work):
    """08:836–853. Preflight both ledgers before reproducing the disputed pair."""
    from .consensus import Pending

    sender = tx.sender.account
    current = grants.LiabilityRules(maturity=before.parameter(7, "Maturity"),
                                    filing_deposit=before.parameter(8, "ScoreDeposit"))
    deposit = current.filing_deposit
    try:
        if isinstance(action, ScoreDispute):
            require(before.spendable(sender) >= deposit, "score deposit")
            check_dispute_bounds(action.proof)
            proof = action.proof
        else:
            proof = action.encode()[1:]
        if lookup is None:
            raise Pending("missing-data")
        filing = lookup(proof)
        target, origin = filing.target, filing.rules
        require(target.height == h and target.net == tx.net, "filing sibling")
        require(before.spendable(sender) >= deposit, "score deposit")
        producer = target.producer
        score = grants.ScoreHeader.decode(target.core, policy=filing.policy)
        restored = grants.restored_filing_grant(score, target.score_auth, target.bond, filing.backing,
                                               before.mining_backing(producer), before.mining_events(producer), origin)
        loss = grants.filing_loss(score, restored, sender, origin, current)
        equal = before.copy()
        equal.debit(sender, deposit)
        mismatch = before.copy()
        mismatch.save_mining_grant(producer, loss.grant)
        mismatch.award(*loss.reporter_credit)
        equal_bill = writes(before, equal)
        mismatch_bill = writes(before, mismatch)
    except upgrade.StageOverflow:
        raise
    except ValueError:
        return before, 1, 0, 0, 0, 0, (), None

    if max(equal_bill, mismatch_bill) > remaining:
        return before, 2, remaining, 0, 0, 0, (), None
    require(filing.work <= available_work, "dispute work")
    try:
        verdict = filing.verify()
    except InvalidCommitment:
        return before, 1, 0, 0, 0, 0, (), None
    completed = FilingVerdict(target, filing.proof, verdict)
    if verdict["upheld"]:
        return mismatch, 0, mismatch_bill, loss.burned, filing.work, filing.check_work, (), completed
    return equal, 0, equal_bill, deposit, filing.work, filing.check_work, (), completed


def dispatch(before, tx, action, h, trial, remaining, lookup, available_work, blockers,
             index, parent, postings, budget, grant, gross, reserved, evidence=None, current=None):
    """Return effects, status, billed writes, destruction, raw work, local work, events and any completed filing."""
    if isinstance(action, (ScoreDispute, CompactFiling)):
        return dispatch_filing(before, tx, action, h, remaining, lookup, available_work)
    if isinstance(action, SAFETY_ACTIONS):
        return dispatch_safety(before, tx, action, h, remaining, available_work, budget, evidence, current or {})

    sender = tx.sender.account
    after = before.copy()
    fail = before, 1, 0, 0, 0, 0, (), None
    exhaust = before, 2, remaining, 0, 0, 0, (), None
    def new_id(space):
        return H("object-id", tx.id+u16(index)+u32(0)+u8(space))

    def charge_native(amount):
        if grant:
            gross[Z] = gross.get(Z, 0)+amount
            grant.spend(h, gross, reserved)

    if isinstance(action, payments.Payment):
        used, burn = 0, 0
        try:
            if action.tag == 1:
                r = Reader(action.fields)
                asset = r.take(32)
                count = r.count(256, 48)
                require(count and (asset == Z or (asset in before.assets and not before.assets[asset].unique)))
                for _ in range(count):
                    if used+1000 > remaining:
                        return exhaust
                    used += 1000
                    step = payments.Step(after, sender, grant, gross)
                    step.transfer(r.take(32), asset, r.uint(16))
                    step.check(before, h, reserved)
                    used += step.creation_work() + writes(before, after)
                    if used > remaining:
                        return exhaust
                    before, after = after, after.copy()
            else:
                step = payments.Step(after, sender, grant, gross)
                burn = step.apply(action, h, new_id)
                step.check(before, h, reserved)
                used = step.creation_work() + writes(before, after)
        except ValueError:
            return before, 1, used, 0, 0, 0, (), None
        return (after, 0, used, burn, 0, 0, (), None) if used <= remaining else exhaust

    created = 0
    try:
        if grant:
            if isinstance(action, market.MarketAction):
                if action.tag == 36:
                    recipient = action.fields[:32]
                else:
                    tab = before.tabs.get(action.fields[:32])
                    require(tab)
                    recipient = tab.provider if action.tag == 37 else tab.client
                require(grant.permits(sender, recipient))
            elif isinstance(action, bounties.BountyOpen):
                require(grant.recipients is None, "bounty scope")
        if isinstance(action, tuple):
            to, amount = action
            if amount is None:
                require(to != sender and to in after.accounts and sender not in blockers and sender not in after.blockers(h))
                cost = sum(64*(32+len(after.accounts[k].encode())) for k in (sender, to))
                return (after, 0, cost, 0, 0, 0, (), None) if cost <= remaining else exhaust
            step = payments.Step(after, sender, grant, gross)
            step.transfer(to, Z, amount)
            step.check(before, h, reserved)
            created = step.creation_work()
        elif isinstance(action, ChangeAuthority):
            action.apply(after, sender, h)
        elif isinstance(action, bounties.BountyOpen):
            action.open(after, new_id(7), sender, h, budget)
            charge_native(before.spendable(sender)-after.spendable(sender))
        elif isinstance(action, bounties.BountyReveal):
            work, checking = action.preflight(after, h)
        elif isinstance(action, bounties.BountySettle):
            action.settle(after, h, sender, grant)
        elif isinstance(action, market.MarketAction):
            action.apply(after, sender, new_id, h, tx.net)
            if action.tag in (36, 37):
                charge_native(before.spendable(sender)-after.spendable(sender))
        elif isinstance(action, market.ProviderDispute):
            work, checking, decide, good, bad = action.preflight(parent, before, sender, h)
        elif isinstance(action, upgrade.Propose):
            postings.post(after, action, sender, h, parent)
        elif isinstance(action, MiningGrantAction):
            account, mining = grants.open_grant(sender, tx.id, before.accounts[sender], action.key,
                                                 action.limit, before.deposit_rate(),
                                                 before.mining_grant(sender))
            after.accounts[sender] = account
            after.save_mining_grant(sender, mining)
        elif isinstance(action, MiningClose):
            account, mining = grants.close_grant(before.mining_grant(sender), action.grant,
                                                  before.accounts[sender], before.mining_events(sender))
            after.accounts[sender] = account
            after.save_mining_grant(sender, mining)
        elif isinstance(action, ExamSeal):
            require(after.exams is not None)
            seal = after.exams.reserve(tx.id, sender, h, action,
                                       rate=after.deposit_rate(),
                                       minimum=after.parameter(8, "ExamDeposit"),
                                       maturity=after.parameter(7, "Maturity"),
                                       trial_blocks=after.parameter(6, "TrialBlocks"))
            after.debit(sender, seal.amount)
        elif isinstance(action, ExamOpen):
            require(after.exams is not None)
            seal = after.exams.preflight(action, sender, h, trial)
            after.award(seal.trial.b + seal.maturity, sender, seal.amount)
        else:
            raise ValueError("unsupported action")
    except upgrade.StageOverflow:
        raise
    except ValueError:
        return fail
    if isinstance(action, market.ProviderDispute):
        choices = [(state, writes(before, state), burn) for state, burn in (good, bad)]
        if any(cost > remaining for _, cost, _ in choices):
            return exhaust
        require(work <= available_work, "14 §5 dispute work")
        state, cost, burned = choices[int(decide())]
        return state, 0, cost, burned, work, checking, (), None
    if isinstance(action, bounties.BountyReveal):
        require(work <= available_work, "08 §6.2 bounty work")
        action.score(after)
        cost = writes(before, after)
        if cost > remaining:
            return before, 2, remaining, 0, work, checking, (), None
        return after, 0, cost, 0, work, checking, (), None
    cost = created + writes(before, after)
    if cost > remaining:
        return exhaust
    if isinstance(action, ExamSeal):
        after.exams.seal(tx.id, seal)
        return after, 0, cost, 0, 0, 0, (), None
    if not isinstance(action, ExamOpen):
        return after, 0, cost, 0, 0, 0, (), None
    good = action.post.agrees(action.salt, seal.digest, after.exams.tokenize)
    if not good:
        after = before.copy()
    after.exams.complete(tx.id, action, good)
    event = tx.id + blob(V1 + u8(not good))
    return after, 0, cost if good else 0, 0 if good else seal.amount, 0, 0, (event,), None


def settle(book, transactions, net, height, base=1, *, trial=None, lookup=None, close_blockers=(),
           available_work=BUDGET, parent=None, postings=None, budget=BUDGET, policy=None, observe_filing=None,
           evidence=None):
    """Private block replay. Never mutate the caller's parent, even on invalid inclusion."""
    require(len(transactions) <= book.parameter(6, "BlockTx"))
    installed = SAFETY_POLICY if book.safety_terms is not None else (book.settings or {}).get(OUTCOME_FLAG, (0,))[0]
    if policy is not None:
        transaction_version(policy)
        require(policy != SAFETY_POLICY or installed == SAFETY_POLICY, "signing policy requires bound safety terms")
        if installed != SAFETY_POLICY:
            _isolated_net(net)
        require(policy == installed, "transaction policy differs from installed settings")
    elif installed == 1:
        _isolated_net(net)
    policy = installed
    result = book.copy()
    result.base_rate = base
    ids, witnesses, receipts, bills = [], [], [], []
    seen = set()
    prior = None
    filing = None
    units_total = extra = work = checking = 0
    limits = ExamLimits(settings=book.settings, policy=policy)
    current = {}
    postings = postings or upgrade.Postings()
    decoded = []
    for index, data in enumerate(transactions):
        parsed = decode_signed(data, limits)
        tx = parsed[0]
        check_signer_routes(tx)
        prior = check_order(tx, index, height, prior, seen)
        decoded.append(parsed)
    for index, (data, parsed) in enumerate(zip(transactions, decoded, strict=True)):
        tx, payer, reserve, intrinsic, witness = inclusion(result, len(data), parsed, net, height, base, policy=policy)
        if parent is not None:
            for action in tx.actions:
                if isinstance(action, upgrade.Propose):
                    postings.prepare_speculatively(result, action.proposal, parent.rules, height)
        tid, sender = tx.id, tx.sender.account
        first = tx.actions[0]
        scratch = result
        units, status, failed, events, completed = intrinsic, 0, None, (), None
        grant_id = (sender, tx.sender.session)
        grant = result.sessions.get(grant_id)
        gross, destruction = {}, 0
        for i, action in enumerate(tx.actions):
            units += 1000
            if units > tx.limit:
                status = 2
            else:
                scratch, status, cost, burned, raw_work, local_work, events, completed = dispatch(
                    scratch, tx, action, height, trial, tx.limit-units, lookup, available_work-work, close_blockers,
                    i, parent, postings, budget, grant, gross, 0 if tx.sponsor else reserve, evidence, current)
                units += cost
                destruction += burned
                work += raw_work
                checking += local_work
            if status:
                failed, units, scratch = u16(i), min(units, tx.limit), result
                break
        if not status:
            extra += destruction
            if isinstance(first, SafetyCommit):
                current[tid] = tx
            if isinstance(completed, FilingVerdict):
                filing = completed
                if observe_filing is not None:
                    # The verified proof survives rejection of the paying block.
                    observe_filing(filing)
        else:
            events = ()
        if grant:
            scratch.sessions[grant_id] = grant.spend(height, {} if status else gross,
                                                     0 if tx.sponsor else base_fee(base, units)+tx.tip)
        refund = reserve - base_fee(base, units) - tx.tip
        scratch.accounts[payer] = replace(scratch.accounts[payer], balance=scratch.spendable(payer) + refund)
        if not status and isinstance(first, tuple) and first[1] is None:
            to = first[0]
            balance = scratch.spendable(to) + scratch.spendable(sender)
            require(balance < 2**128)
            scratch.accounts[to] = replace(scratch.accounts[to], balance=balance)
            scratch.accounts[sender] = replace(scratch.accounts[sender], balance=0)
        result = scratch
        units_total += units
        require(units_total <= book.parameter(7, "FeeLimit"), "fee limit")
        ids.append(tid)
        witnesses.append(witness)
        fee_burn = base_fee(base, units)
        require(fee_burn + tx.tip + refund == reserve and refund >= 0, "fee conservation")
        safety_outcome = completed.outcome if not status and isinstance(completed, ClaimReceipt) else None
        receipt = (V2 if policy == SAFETY_POLICY else V1) + tid + u8(status) + option(failed) + u64(units)
        receipt += u128(fee_burn) + u128(tx.tip) + seq(events, 32)
        if policy == SAFETY_POLICY:
            receipt += option(None if safety_outcome is None else u8(safety_outcome))
        receipts.append(receipt)
        bills.append(dict(status=status, intrinsic=intrinsic, units=units, reserve=reserve,
                          burn=fee_burn, tip=tx.tip, returned=refund))
    tips = sum(b["tip"] for b in bills)
    # Each bill rounds once; the block burns the sum of the per-transaction burns.
    burn = sum(b["burn"] for b in bills) + extra
    require(0 <= tips < 2**128 and 0 <= burn < 2**128, "block fee overflow")
    return result, dict(ids=ids, witnesses=witnesses, receipts=receipts, bills=bills, units=units_total,
                        roots=(root(ids), root(witnesses), root(receipts)), extra=extra, work=work, check_work=checking,
                        tips=tips, burn=burn, filing=filing, commits=tuple(current.items()))


def execute(accounts, data, net, height, base=1, *, close_blockers=(), policy=None):
    after, summary = settle(Ledger(accounts), [data], net, height, base, close_blockers=close_blockers, policy=policy)
    return after.accounts, summary["receipts"][0], summary["bills"][0]


@dataclass(frozen=True)
class SafetyInclusion:
    """Direct proofs against a checked header under the active signing rules."""
    header: object
    settings: object = None

    def build(self, signed, summary, index):
        header = self.header
        columns = ("ids", "witnesses", "receipts")
        roots = (header.tx_root, header.witness_root, header.receipt_root)
        paths = []
        for column, expected in zip(columns, roots, strict=True):
            entries = summary[column]
            require(len(entries) == header.tx_count, "transaction count")
            digest, path = list_branch(entries, index, header.tx_count)
            require(digest == expected, "transaction roots")
            paths.append(path)
        tx = u16(4) + header.id + signed + paths[0] + paths[1]
        receipt = u16(4) + tx + summary["receipts"][index] + paths[2]
        self.verify_receipt(receipt, summary["ids"][index], index)
        return tx, receipt

    def _read_tx(self, r, tx_id, index):
        header = self.header
        r.version(u16(4))
        require(r.take(32) == header.id, "transaction block")
        cap = rule_values(self.settings, 6, "BlockTx")[0]
        start = r.pos
        tx, _, _, bundle = read_signed(r, ExamLimits(settings=self.settings, policy=SAFETY_POLICY))
        core = tx.encode()
        require(r.range_bytes(start+2, r.pos-len(bundle)+2) == core and tx.net == header.net and tx.id == tx_id,
                "transaction identity")
        check_signer_routes(tx)
        read_list_proof(r, tx_id, header.tx_root, index, header.tx_count, cap)
        read_list_proof(r, H("tx-witness", bundle), header.witness_root, index, header.tx_count, cap)
        return tx, cap

    def verify_tx(self, data, tx_id, index):
        r = Reader(data)
        tx, _ = self._read_tx(r, tx_id, index)
        r.finish()
        return tx

    def verify_receipt(self, data, tx_id, index):
        r = Reader(data)
        r.version(u16(4))
        tx, cap = self._read_tx(r, tx_id, index)
        start = r.pos
        r.version(V2)
        require(r.take(32) == tx_id, "receipt identity")
        status, failed = r.tag((0, 1, 2)), r.option(lambda: r.uint(2))
        require((failed is None) == (status == 0) and (failed is None or failed < len(tx.actions)),
                "receipt status")
        units, fee, tip = r.uint(8), r.uint(16), r.uint(16)
        rate = fee_rate(fee, units)
        require(0 < units <= tx.limit and rate is not None and rate <= tx.max_base
                and tip == tx.tip and (status != 2 or units == tx.limit), "receipt fees")
        if status == 0 and isinstance(tx.actions[0], ExamOpen):
            require(r.count(32) == 1 and r.take(32) == tx_id and r.blob(256) in (V1+b"\0", V1+b"\1"),
                    "receipt event")
        else:
            require(r.count(32) == 0, "receipt events")
        outcome = r.option(lambda: r.tag(range(4)))
        require((outcome is not None) == (status == 0 and isinstance(tx.actions[0], SafetyOpen)), "receipt outcome")
        receipt = r.range_bytes(start, r.pos)
        read_list_proof(r, receipt, self.header.receipt_root, index, self.header.tx_count, cap)
        r.finish()
        return receipt


def debit_slot(ring, height, gross, limit):
    """08 §4, one asset after authorization. Zero leaves stale bytes alone."""
    require(len(ring) == 144 and 0 <= height < 2**64 and 0 <= gross <= limit < 2**128)
    require(all(0 <= h <= height and 0 <= n < 2**128 for h, n in ring))
    require(sum(n for h, n in ring if height - h < 144) + gross <= limit, "allowance")
    if not gross:
        return ring
    slot = height % 144
    h, prior = ring[slot]
    return ring[:slot] + ((height, gross + (prior if h == height else 0)),) + ring[slot+1:]


def deposit_step(balance, charges, returns):
    """08 §2.2, one payer's authorization at step entry, before any refund."""
    require(all(0 <= n < 2**128 for n in (balance, *charges, *returns)))
    gross = sum(charges)
    require(gross <= balance, "prefunding")
    closing = balance - gross + sum(returns)
    require(closing < 2**128)
    return closing, gross
