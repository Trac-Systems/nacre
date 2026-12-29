"""Mining-only backing, isolated principals and post-finality returns (spec 09 §2)."""
from dataclasses import dataclass, replace

from .admission import MigrationCharge, check_regular_one_unit
from .capacity import CapacityRules
from .consensus import HEADER_CORE_BYTES, SAFETY_ROWS, item_total
from .crypto import SAFETY_POLICY, _rule_paths, training_version, validate_rule, verify
from .model import MAX_U64, MAX_U128
from .nbe import H, Reader, V1, checked_net, require, u8, u64, u128
from .outcome import BASE_ROWS
from .trials import MissingTrialData


@dataclass(frozen=True)
class LiabilityRules:
    block_pay: int = 25000000
    minimum: int = 1000000
    factor: int = 2
    reporter_numerator: int = 1
    reporter_denominator: int = 4
    finality: int = 24
    maturity: int = 100
    unbonded_budget: int = 300000000000000
    filing_deposit: int = 100000


def required_bond(reward, tips, rules=LiabilityRules()):
    require(all(type(amount) is int and amount >= 0 for amount in (rules.block_pay, reward, tips)),
            "score exposure")
    exposure = rules.block_pay + reward + tips
    require(exposure <= MAX_U128, "score bond overflow")
    amount = max(rules.minimum, rules.factor * exposure)
    require(amount <= MAX_U128, "score bond overflow")
    return amount


def split_forfeiture(amount, rules=LiabilityRules()):
    require(0 < amount <= MAX_U128, "forfeiture amount")
    q, r = divmod(amount, rules.reporter_denominator)
    reporter = q * rules.reporter_numerator + r * rules.reporter_numerator // rules.reporter_denominator
    return reporter, amount - reporter


@dataclass(frozen=True)
class MiningProof:
    grant: bytes
    signature: bytes

    def encode(self):
        require(len(self.grant) == 32 and len(self.signature) == 3374
                and self.signature[:1] == b"\0", "mining proof")
        return self.grant + self.signature

    @classmethod
    def read(cls, reader):
        proof = cls(reader.take(32), reader.take(3374))
        proof.encode()
        return proof


@dataclass(frozen=True)
class ScoreHeader:
    """The work-covered prefix through bond and its liability fields."""
    prefix: bytes
    net: bytes
    height: int
    parent: bytes
    producer: bytes
    rows: int
    bond: int
    policy: int = 0

    @classmethod
    def decode(cls, prefix, *, policy=0):
        """Decode the fixed prefix under the block column selected by ancestry."""
        require(len(prefix) == HEADER_CORE_BYTES, "score header prefix")
        reader = Reader(prefix)
        reader.version(training_version(policy))
        net = checked_net(reader.take(8))
        reader.take(32)  # genesis
        height = reader.uint(8)
        require(height > 0, "score header height")
        parent = reader.take(32)
        reader.take(16)  # timestamp and work
        producer = reader.take(32)
        reader.take(6 * 32 + 4 + 3 * 32)  # rules through state, Tx count and roots
        rows = reader.uint(8)
        reader.take(32 + 3 * 8 + 32 + 8 + 32)
        bond = reader.uint(16)
        reader.finish()
        return cls(prefix, net, height, parent, producer, rows, bond, policy)

    def signed_core(self, proof):
        proof.encode()
        require(self == self.decode(self.prefix, policy=self.policy), "score header fields")
        return self.prefix + proof.grant


def check_mode(header, proof, reward, tips, production_charge, usage=None,
               *, rules=LiabilityRules(), capacity_rules=CapacityRules(), comparisons=None,
               rows_per_comparison=None, one_unit_framing=False, migration=None):
    """Check rowless, zero-bond full replay, or positive-bond mode.

    The caller executes the prescribed full or sampled verification. For a
    keyless comparison production_charge includes both panels and positions.
    """
    required = required_bond(reward, tips, rules) if header.rows else 0
    return check_quoted_mode(header, proof, required, production_charge, usage, rules=rules,
                             capacity_rules=capacity_rules, comparisons=comparisons,
                             rows_per_comparison=rows_per_comparison, one_unit_framing=one_unit_framing,
                             migration=migration)


def check_quoted_mode(header, proof, required, production_charge, usage=None,
                      *, rules=LiabilityRules(), capacity_rules=CapacityRules(), comparisons=None,
                      rows_per_comparison=None, one_unit_framing=False, migration=None):
    """Validate the selected mode using the checked liability of the rows."""
    require(header == ScoreHeader.decode(header.prefix, policy=header.policy), "score header fields")
    if header.rows == 0:
        require(header.bond == 0 and proof is None and comparisons in (None, 0) and migration is None,
                "rowless mining mode")
        return "rowless"
    if header.policy != 1 or migration is not None:
        width = SAFETY_ROWS if header.policy == SAFETY_POLICY else BASE_ROWS
        require(rows_per_comparison in (None, width), "score row count")
        rows_per_comparison = width
        if comparisons is None:
            comparisons = header.rows // width
    require(rows_per_comparison is not None and rows_per_comparison >= BASE_ROWS
            and comparisons is not None and comparisons > 0
            and header.rows == item_total(rows_per_comparison, comparisons, 0), "score row count")
    require(0 < required <= MAX_U128, "score bond")
    if migration is not None:
        require(isinstance(migration, MigrationCharge) and comparisons == 1
                and production_charge == migration.work <= rules.unbonded_budget, "migration score mode")
    if header.bond == 0:
        require(proof is None and comparisons == 1, "keyless comparison")
        if migration is None:
            require(usage is not None, "keyless comparison")
            check_regular_one_unit(usage, production_charge, one_unit_framing, rules.unbonded_budget, capacity_rules)
        return "full"
    require(isinstance(proof, MiningProof) and header.bond == required, "score bond")
    proof.encode()
    return "backed"


@dataclass(frozen=True, order=True)
class Return:
    due: int
    owner: bytes
    amount: int

    @property
    def subject_key(self):
        return H("state-key", u8(26) + self.owner)

    def encode(self):
        require(len(self.owner) == 32 and 0 < self.amount <= MAX_U128, "mining return")
        return V1 + u8(1) + u128(self.amount) + self.owner


@dataclass(frozen=True)
class Grant:
    owner: bytes
    id: bytes
    epoch: int
    key: bytes
    limit: int
    free: int
    locked: int = 0
    revoked: bool = False
    rate: int = 1000
    deposit: int = 2172000

    def __post_init__(self):
        require(len(self.owner) == len(self.id) == 32 and 0 <= self.epoch <= MAX_U64
                and self.key[:1] == b"\0" and len(self.key) == 1985, "mining grant identity")
        require(0 < self.limit <= MAX_U128 and min(self.free, self.locked) >= 0
                and self.free + self.locked <= self.limit, "mining grant principal")

    def encode(self):
        """26 class D leaf. Return indices are 21 events, stored separately."""
        return (V1 + self.owner + u128(self.rate) + u128(self.deposit) + self.id
                + u64(self.epoch) + self.key + u128(self.limit) + u128(self.free)
                + u128(self.locked) + u8(self.revoked))

    @classmethod
    def decode(cls, owner, data):
        reader = Reader(data, 2140)
        reader.version(V1)
        require(reader.take(32) == owner, "grant depositor")
        rate, deposit = reader.uint(16), reader.uint(16)
        grant = cls(owner, reader.take(32), reader.uint(8), reader.take(1985),
                    reader.uint(16), reader.uint(16), reader.uint(16), reader.boolean(), rate, deposit)
        reader.finish()
        require(rate > 0 and deposit == (32 + len(data)) * rate, "grant deposit")
        return grant

    @property
    def remaining(self):
        return self.free + self.locked


def validate_events(grant, events):
    events = tuple(events)
    require(all(event.owner == grant.owner and 0 < event.amount <= MAX_U128
                and 0 < event.due <= MAX_U64 for event in events), "mining return subject")
    require(len({event.due for event in events}) == len(events)
            and sum(event.amount for event in events) == grant.locked, "mining return reconciliation")
    return events


def open_grant(owner, tx_id, account, key, limit, rate, existing=None):
    """Apply sole Master action 42 after inclusion fees have been reserved."""
    require(existing is None and account.auth is not None and rate > 0 and key[:1] == b"\0"
            and len(key) == 1985, "grant setup")
    validate_rule(b"\0" + key)
    require(all(key != member for _, members in _rule_paths(account.auth)
                for member, _ in members), "account key reused for mining")
    draft = Grant(owner, tx_id, account.epoch, key, limit, limit, rate=rate, deposit=0)
    deposit = (32 + len(draft.encode())) * rate
    require(limit + deposit <= account.balance and account.locked + deposit <= MAX_U128, "grant setup funds")
    funded = replace(account, balance=account.balance - limit - deposit, locked=account.locked + deposit)
    return funded, replace(draft, deposit=deposit)


def close_grant(grant, grant_id, account, events):
    """Apply sole Master action 43. The caller supplies the sender's 26 leaf."""
    require(grant is not None and grant.id == grant_id, "grant close ID")
    validate_events(grant, events)
    if grant.locked:
        require(not grant.revoked, "grant already revoked")
        return account, replace(grant, revoked=True)
    balance = account.balance + grant.free + grant.deposit
    require(balance <= MAX_U128 and account.locked >= grant.deposit, "grant close funds")
    return replace(account, balance=balance, locked=account.locked - grant.deposit), None


@dataclass(frozen=True)
class Backing:
    grant: Grant | None
    auth_epoch: int


def backing_grant(owner, grant_id, bond, parent, current=None):
    """Resolve the same grant and free principal at both checked snapshots."""
    require(bond > 0, "positive backing")

    def available(snapshot):
        grant = snapshot.grant
        require(grant is not None and grant.id == grant_id and grant.owner == owner
                and grant.epoch == snapshot.auth_epoch and not grant.revoked
                and grant.free >= bond, "mining grant backing")
        return grant

    before = available(parent)
    after = before if current is None else available(current)
    require((after.id, after.owner, after.epoch, after.key, after.limit) ==
            (before.id, before.owner, before.epoch, before.key, before.limit), "changed mining grant")
    return after


def check_backing(header, proof, bond, parent, current=None):
    """Authenticate the signed liability using parent and post-Tx or restored principal."""
    require(isinstance(proof, MiningProof) and header.bond == bond > 0 and header.rows > 0, "positive backing")
    core = header.signed_core(proof)
    grant = backing_grant(header.producer, proof.grant, bond, parent, current)
    verify(grant.key, proof.signature, header.net, "score-attest", core, policy=header.policy)
    return grant


def lock(header, proof, reward, tips, parent, current, events, rules=LiabilityRules()):
    """Move post-Tx principal into lock and return a due-index delta."""
    require(current is not None, "missing post-Tx backing")
    grant = check_backing(header, proof, required_bond(reward, tips, rules), parent, current)
    return reserve_lock(grant, header.bond, header.height, events, rules)


def reserve_lock(grant, bond, height, events, rules=LiabilityRules()):
    require(0 < bond <= grant.free, "mining grant principal")
    events = validate_events(grant, events)
    event = Return(height + rules.finality + 1, grant.owner, bond)
    result = replace(grant, free=grant.free - bond, locked=grant.locked + bond)
    return result, validate_events(result, events + (event,))


def mature_return(grant, events, event, height):
    """Apply event 1 once to the due entry even after revocation or rotation."""
    events = validate_events(grant, events)
    require(event.due == height and event in events, "due mining return")
    result = replace(grant, free=grant.free + event.amount, locked=grant.locked - event.amount)
    return result, validate_events(result, tuple(saved for saved in events if saved != event))


@dataclass(frozen=True)
class FilingResult:
    grant: Grant
    reporter_credit: tuple | None  # (unlock height, account, units)
    deposit_return: int
    burned: int


def restored_filing_grant(target, proof, bond, parent, restored, events, origin):
    """Check the signed liability against the common parent and restored state."""
    require(restored is not None, "missing restored backing")
    grant = check_backing(target, proof, bond, parent, restored)
    events = validate_events(grant, events)
    require(all(event.due != target.height + origin.finality + 1 for event in events), "orphan score lock")
    return grant


def filing_loss(target, restored, reporter, origin, current):
    """Quote the full debit and award using the target and replacement terms."""
    share, burned = split_forfeiture(target.bond, origin)
    unlock = maturity_height(target.height, current)
    require(len(reporter) == 32, "reporter credit")
    return FilingResult(replace(restored, free=restored.free - target.bond),
                        (unlock, reporter, share), current.filing_deposit, burned)


def settle_filing(target, target_id, proof, reward, tips, replacement, replacement_id,
                  reporter, mismatch, parent, restored, events, *, origin=LiabilityRules(),
                  current=LiabilityRules()):
    """Settle an authenticated 08 sibling verdict with the original lock absent.

    The filing verifier supplies the checked target prefix, actual item
    verdict and original terms. Inclusion and deposit funding precede this step.
    """
    require(target_id != replacement_id and (target.height, target.parent, target.net) ==
            (replacement.height, replacement.parent, replacement.net), "filing sibling")
    grant = restored_filing_grant(target, proof, required_bond(reward, tips, origin),
                                  parent, restored, events, origin)
    if not mismatch:
        return FilingResult(grant, None, 0, current.filing_deposit)
    return filing_loss(target, grant, reporter, origin, current)


def maturity_height(height, rules=LiabilityRules()):
    unlock = height + rules.maturity
    require(0 < height < unlock <= MAX_U64, "award maturity")
    return unlock


def payments_needed(amount, block_pay=25000000):
    require(amount >= 0 and block_pay > 0, "recapitalization amount")
    return (amount + block_pay - 1) // block_pay


@dataclass(frozen=True)
class GrantSetupQuote:
    signed_bytes: int
    units: int
    deposit: int


def grant_setup_quote(installed, rate=1000):
    """Quote sole unsponsored 42 with an empty memo and a Single(Hybrid) Master."""
    require(0 < rate <= MAX_U128 // 2172, "grant setup rate")
    signed_bytes, account_write = (5485, 2243) if installed else (7471, 2243)
    return GrantSetupQuote(signed_bytes, 2000 + 16 * signed_bytes + 64 * (account_write + 2172),
                           rate * 2172)


def usable_bond(required, owner, configured, key, parent, post_tx):
    """Check signing capacity before producing a mining proof."""
    if not required or configured is None or key is None or parent is None or post_tx is None:
        return 0
    before, after = parent.grant, post_tx.grant
    if before is None or after is None or (before.epoch, before.limit) != (after.epoch, after.limit):
        return 0
    return required if all(grant.owner == owner and grant.id == configured and grant.key == key
                           and grant.epoch == snapshot.auth_epoch and not grant.revoked
                           and grant.free >= required
                           for grant, snapshot in ((before, parent), (after, post_tx))) else 0


@dataclass(frozen=True)
class GrantExposurePoint:
    height: int
    remaining: int | None
    collected: int = 0
    returned: int | None = None


@dataclass(frozen=True)
class GrantExposure:
    id: bytes
    limit: int
    lost: int
    closed: int | None
    returned: int
    pinned: bool
    rollback_risk: int


def grant_exposure(grant_id, limit, opened, at, pin, history):
    """Reconcile a grant's verified creation, collections and close with checked leaves.

    Supply contiguous selected-branch observations from creation through At.
    The caller authenticates the 42/43/55 effects, epochs, locks and returns.
    """
    require(len(grant_id) == 32 and 0 < limit <= MAX_U128
            and 0 < opened <= at <= MAX_U64 and 0 <= pin <= MAX_U64, "grant exposure inputs")
    previous, lost, closed, returned, risk = limit, 0, None, 0, 0
    rows = iter(history)
    for height in range(opened, at + 1):
        row = next(rows, None)
        if row is None or row.height != height:
            raise MissingTrialData("incomplete grant exposure history")
        require(0 <= row.collected <= previous and (height != opened or not row.collected),
                "grant exposure loss")
        previous -= row.collected
        lost += row.collected
        if row.returned is not None:
            require(closed is None and row.remaining is None
                    and row.returned == previous, "grant exposure close")
            closed, returned, previous = height, row.returned, 0
        else:
            require(row.remaining == (previous if closed is None else None), "grant exposure leaf")
        if pin <= height < at:
            risk = max(risk, previous)
    require(next(rows, None) is None, "grant exposure range")
    pinned = closed is not None and closed <= pin
    return GrantExposure(grant_id, limit, lost, closed, returned, pinned, 0 if pinned else risk)


@dataclass(frozen=True)
class MiningGrantStatus:
    configured: bytes | None
    current: bytes | None
    limit: int
    free: int
    locked: int
    lost: int
    remaining_risk: int
    usable_bond: int
    last_closed: GrantExposure | None


def mining_grant_status(configured, current, usable, exposures):
    """Project status alongside the checked payout's creation-ordered exposure rows."""
    last_closed = None
    for exposure in exposures:
        # A tie goes to the later entry in creation order.
        if exposure.closed is not None and (last_closed is None or exposure.closed >= last_closed.closed):
            last_closed = exposure
    if current is None:
        require(usable == 0, "missing mining grant")
        return MiningGrantStatus(configured, None, 0, 0, 0, 0, 0, 0, last_closed)
    require(0 <= usable <= current.free and (usable == 0 or current.id == configured),
            "usable mining bond")
    return MiningGrantStatus(configured, current.id, current.limit, current.free, current.locked,
                             current.limit - current.remaining, current.remaining, usable, last_closed)
