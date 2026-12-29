"""08 §§2.3–4. Authority and session changes on the action copy."""
from dataclasses import dataclass, replace

from .consensus import Session
from .crypto import (SAFETY_POLICY, WITNESS_WIDTHS, _read_master_authority, read_key, read_proof,
                     read_rule, validate_rule, verify_rule, verify_session)
from .ledger_leaf import TRAINING_PLEDGE
from .nbe import Reader, Z, blob, require, u8, varint


def verify_pledge(commit, state, height, sizes, initial=None):
    """Verify the author's separate authorization and return its session key, if any."""
    require(commit.policy == SAFETY_POLICY, "pledge signing policy")
    maximum = sizes["authority_bytes"]
    require(len(commit.risk_auth) <= maximum, "pledge authority capacity")
    reader = Reader(commit.risk_auth)
    reader.version()
    if reader.tag((0, 1)) == 1:
        key = commit.author, reader.uint(4)
        require(initial is None, "pledge initial rule")
        reader.tag((0,))
        proof = read_proof(reader)
        reader.finish()
        session = eligible_session(state.accounts, state.sessions, *key, height)
        require(session.permissions & TRAINING_PLEDGE, "session pledge permission")
        verify_session(session, proof, commit.net, "safety-pledge", commit.core, policy=commit.policy)
        return key
    author = state.accounts.get(commit.author)
    rule, proof = _read_master_authority(blob(commit.risk_auth, maximum), commit.author,
                                         author.auth if author is not None else None, **sizes)
    require(initial is None or rule == initial, "pledge initial rule")
    verify_rule(rule, proof, commit.net, "safety-pledge", commit.core, policy=commit.policy)
    return None


@dataclass(frozen=True)
class ChangeAuthority:
    tag: int
    fields: bytes

    def encode(self):
        return u8(self.tag)+self.fields

    @classmethod
    def read(cls, r, tag):
        start = r.pos
        if tag in (2, 5):
            read_rule(r)
        elif tag == 3:
            _grant(r, 0)
        elif tag == 4:
            r.take(36)
        elif tag == 7:
            r.take(32)
        return cls(tag, r.range_bytes(start, r.pos))

    def apply(self, book, sender, h):
        tag = self.tag
        who = self.fields if tag == 7 else sender
        require(who in book.accounts)
        a = book.accounts[who]
        if tag == 3:
            grant, calls, limits = _grant(Reader(self.fields), a.epoch)
            require(not calls, "08 §9 disabled")
            require(all(n for _, n in limits), "positive asset limits")
            grant.validate()
            require(book.safety_terms is not None or not grant.permissions & TRAINING_PLEDGE,
                    "session grant constraints")
            proof = 1 + WITNESS_WIDTHS[grant.public[0]]
            if grant.co_key is not None:
                proof += WITNESS_WIDTHS[grant.co_key[0]]
            # Unsponsored transfer, Session ID, SignedTx version and payer option.
            require(186 + 4 + 3 + proof <= book.parameter(8, "SignedTxBytes"),
                    "session transaction capacity")
            commitment_permissions = TRAINING_PLEDGE | (1 << 48)
            if grant.permissions & (commitment_permissions | (1 << 49)):
                content = 8 + proof
                counted = content + len(varint(content))
                require(content <= book.parameter(6, "AuthorityBytes"), "session authority capacity")
                if grant.permissions & commitment_permissions:
                    require(244 + 40 + 1 + counted <= book.parameter(6, "CommitBytes"),
                            "session commitment capacity")
                if grant.permissions & (1 << 49):
                    require(230 + counted <= book.parameter(6, "RevealBytes"), "session reveal capacity")
            book.install_session(who, grant, h)
            return
        if tag == 4:
            key = self.fields[:32], int.from_bytes(self.fields[32:], "little")
            require(key in book.sessions)
            grant = book.sessions[key]
            owner = book.accounts[key[0]]
            current = owner.epoch == grant.epoch
            require(sender == key[0] or not current or h >= grant.expiry, "live session")
            _, deposit = book.session_rates.pop(key)
            del book.sessions[key]
            book.accounts[key[0]] = replace(owner, session_count=owner.session_count-int(current),
                                            locked=owner.locked-deposit, balance=owner.balance+deposit)
            return
        if tag in (2, 5):
            validate_rule(self.fields, book.settings)
        if tag == 5:
            require(a.pending is None and a.auth[0] == 2)
            deadline = h+int.from_bytes(a.auth[-4:], "little")
            require(deadline < 1 << 64)
            rate = a.auth_rate or book.deposit_rate()
            reserve = max((len(self.fields)+8)*rate, (len(self.fields)-1986)*rate-a.auth_deposit)
            require(reserve <= a.balance)
            book.accounts[who] = replace(a, balance=a.balance-reserve, locked=a.locked+reserve,
                                          pending=(self.fields, deadline), auth_rate=rate, pending_deposit=reserve)
            return
        if tag in (6, 7):
            require(a.pending, "missing recovery")
        if tag == 7:
            require(h >= a.pending[1])
            validate_rule(a.pending[0], book.settings)
        new = a.pending[0] if tag == 7 else self.fields
        a = replace(a, balance=a.balance+a.pending_deposit, locked=a.locked-a.pending_deposit,
                    pending=None, pending_deposit=0)
        if tag != 6:
            rate = a.auth_rate
            if not rate and len(new) > 1986:
                rate = book.deposit_rate()
            deposit = max(0, len(new)-1986)*rate
            delta = deposit-a.auth_deposit
            require(a.epoch < 2**64-1 and a.balance >= delta)
            a = replace(a, balance=a.balance-delta, locked=a.locked+delta, auth=new, auth_rate=rate,
                        auth_deposit=deposit, epoch=a.epoch+1, session_count=0)
        book.accounts[who] = a


def eligible_session(accounts, sessions, author, key_id, height):
    owner = accounts.get(author)
    grant = sessions.get((author, key_id))
    require(owner is not None and owner.auth is not None and 0 <= key_id < owner.next_session
            and grant is not None and grant.epoch == owner.epoch
            and height < grant.expiry, "session scope")
    grant.validate()
    return grant


def _grant(r, epoch):
    key, co = read_key(r), r.option(lambda: read_key(r))
    expiry = r.uint(8)
    limits = [(r.take(32), r.uint(16)) for _ in range(r.count(8, 48))]
    require([k for k, _ in limits] == sorted({k for k, _ in limits}), "asset order")
    recipients = r.option(lambda: tuple(r.items(lambda: r.take(32), 64, 32, True)))
    permissions, lane = r.uint(8), r.uint(2)
    calls = r.items(lambda: (r.take(32), r.string(64), r.take(32), r.uint(16)), 8, 81, True)
    require(len({x[:3] for x in calls}) == len(calls))
    grant = Session(key, epoch, expiry, permissions, dict(limits).get(Z, 0), lane=lane,
                    recipients=recipients, co_key=co,
                    assets=tuple((k, n, ((0, 0),)*144) for k, n in limits if k != Z))
    # A zero declared limit is distinct from an omitted asset at dispatch.
    return grant, calls, limits
