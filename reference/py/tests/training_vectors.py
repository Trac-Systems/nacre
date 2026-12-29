"""Historical training vectors for the archived block format."""
from dataclasses import dataclass, replace
from itertools import count

from blake3 import blake3

from reference.py.nacre_ref.consensus import EXAM_DELAY, K, NET, REGISTER, TRIAL, installed, stamped
from reference.py.nacre_ref.crypto import PURPOSES, _read_master_authority, _verify_rule_digest, read_proof, verify_digest
from reference.py.nacre_ref.edits import declaration_info, footprint, read_declaration
from reference.py.nacre_ref.nbe import H, NONE, Reader, V1, V2, blob, checked_net, option, require, seq, u8, u32, u64, u128
from reference.py.nacre_ref.rewards import commitment_fee


def verify(public, witness, net, purpose, core):
    return verify_digest(public, witness, net, purpose, H(PURPOSES[purpose], core))


def verify_authority(auth, account, net, purpose, core, *, installed):
    rule, proof = _read_master_authority(auth, account, installed)
    return _verify_rule_digest(rule, proof, net, purpose, H(PURPOSES[purpose], core))


def legacy_hide(opening):
    return blake3(opening, derive_key_context="nacre/v1/edit-opening").digest()


def read_commit(r):
    start = r.pos
    r.version(V2)
    net = checked_net(r.take(8))
    anchor, a, j = r.take(32), r.uint(8), r.uint(8)
    rules, pool, author, payer, hidden = (r.take(32) for _ in range(5))
    bounty = r.option(lambda: r.take(32))
    declared = read_declaration(r)
    fee, stamp = r.uint(16), r.uint(8)
    core = r.data[start:r.pos]
    auth = blob(r.blob(32768))
    sponsor = r.option(lambda: blob(r.blob(32768)))
    require(r.pos - start <= 262144)
    raw = r.data[start:r.pos]
    return dict(raw=raw, id=H("commit", raw), core=H("commit-core", core), signed=core,
                attempt=Attempt(anchor, a, j, rules, pool, net), author=author, payer=payer, hidden=hidden,
                bounty=bounty, declared=declared, fee=fee, stamp=stamp, auth=auth, sponsor=sponsor)



def read_reveal(r):
    start = r.pos
    r.version(V2)
    checked_net(r.take(8))
    r.take(32 + 8 + 8)
    domain = r.data[start:r.pos]
    commit, author, salt, payload = (r.take(32) for _ in range(4))
    length, signals = r.uint(8), r.uint(4)
    core = r.data[start:r.pos]
    auth = blob(r.blob(32768))
    require(r.pos - start <= 65536)
    return dict(raw=r.data[start:r.pos], domain=domain, commit=commit, author=author, salt=salt,
                payload=payload, length=length, signals=signals, core=core, auth=auth)


@dataclass(frozen=True)
class Attempt:
    anchor: bytes
    start: int
    trial: int
    rules: bytes
    pool: bytes
    net: bytes = NET

    @property
    def domain(self):
        require(0 < self.start and len(self.anchor) == len(self.rules) == len(self.pool) == 32)
        return V2 + checked_net(self.net) + self.anchor + u64(self.start) + u64(self.trial)

    def opening(self, author, salt, payload):
        require(len(author) == len(salt) == len(payload) == 32)
        return self.domain + author + salt + payload

    def rank(self, seed, core_id):
        require(len(seed) == len(core_id) == 32)
        return V2 + self.net + self.anchor + u64(self.trial) + seed + core_id

    def _sign(self, author, purpose, core, *, delegate=None, session=None, initial=True):
        if delegate:
            key = blob(delegate.public, 4096)
            grant = author.witness(self.net, "training-delegate", self.domain + author.account + key)
            signer = u8(3) + key + blob(grant, 8192)
            return blob(V1 + signer + option(author.rule) + seq([delegate.witness(self.net, purpose, core)]))
        if session:
            index, signer = session
            return blob(V1 + u8(1) + u32(index) + NONE + seq([signer.witness(self.net, purpose, core)]))
        return author.authority(self.net, purpose, core, initial=initial)

    def sign_commit(self, key, hidden, declaration, bounty=None, *, payer=None, payer_initial=True, **signer):
        require(len(hidden) == 32 and (bounty is None or len(bounty) == 32))
        uses, structural = declaration_info(declaration)
        fee = commitment_fee(self.start, self.trial, uses, structural)
        prefix = (self.domain + self.rules + self.pool + key.account + (payer or key).account
                  + hidden + option(bounty) + declaration + u128(fee))
        for stamp in count():
            core = prefix + u64(stamp)
            if stamped(core, free=fee == 0, structural=structural):
                auth = self._sign(key, "commit-sign", core, **signer)
                sponsor = payer.authority(self.net, "commit-pay", core, initial=payer_initial) if payer else None
                return core, auth, core + auth + option(sponsor)

    def sign_reveal(self, key, commit, salt, payload, signals=0, **signer):
        core = self.domain + commit + key.account + salt + H("edit-payload", payload) + u64(len(payload)) + u32(signals)
        auth = self._sign(key, "reveal-sign", core, **signer)
        return core, auth, core + auth

    def _authorize(self, row, accounts, sessions, h, reveal=None):
        author = row["author"]
        rule = installed(accounts, author)
        purpose = "reveal-sign" if reveal else "commit-sign"
        auth = (reveal or row)["auth"]
        core = reveal["core"] if reveal else row["signed"]
        outer = Reader(auth)
        r = Reader(outer.blob(32768))
        outer.finish()
        r.version()
        signer = r.tag((0, 1, 3))
        session = grant = None
        if signer == 0:
            verify_authority(auth, author, self.net, purpose, core, installed=rule)
        else:
            if signer == 3:
                require(rule is None and row["fee"] == 0 and author == row["payer"], "delegate")
                public, signature = r.blob(4096), r.blob(8192)
                r.tag((1,))
                r.tag((0,))
                tag = r.tag((0, 1))
                primary = u8(tag) + r.take((1984, 64)[tag])
                require(H("account", u8(0) + primary) == author)
                grant = r.data[:r.pos]
                verify(primary, signature, self.net, "training-delegate", self.domain + author + blob(public))
            else:
                session = author, r.uint(4)
                r.tag((0,))
                require(rule and session in sessions, "missing session")
                scope = sessions[session]
                scope.encode()
                require(h < scope.expiry and scope.epoch == accounts[author].epoch
                        and scope.permissions & (1 << (49 if reveal else 48)), "session scope")
                proof = read_proof(r)
                require(len(proof) == 1 and scope.co_key is None, "archived hybrid authority fixture")
                verify(scope.public, proof[0], self.net, purpose, core)
            if signer == 3:
                require(r.varint() == 1 and public and public[0] in (0, 1))
                verify(public, r.take((3374, 7921)[public[0]]), self.net, purpose, core)
            r.finish()
        if reveal:
            require(row["grant"] == grant, "changed delegation")
        else:
            payer = row["payer"]
            require((payer == author) == (row["sponsor"] is None), "sponsor")
            if payer != author:
                verify_authority(row["sponsor"], payer, self.net, "commit-pay", core,
                                 installed=installed(accounts, payer))
            row.update(grant=grant, session=session)

    def check_commit(self, raw, profile, bounties=None, *, accounts=None, sessions=None, historical_jobs=(), caps=None):
        r = Reader(raw, 262144)
        row = read_commit(r)
        r.finish()
        require(row["attempt"] == self, "commit anchor, start, trial or rules")
        bounty = row["bounty"]
        if bounty is not None:
            require(bounties and bounty in bounties, "unknown bounty")
            bounties[bounty].check_open(bounty, self.start)
        locks, charge = footprint(row["declared"], profile, self.start - 1, historical_jobs=historical_jobs, caps=caps)
        require(row["fee"] == commitment_fee(self.start, self.trial, len(locks), bool(locks.change)), "commit fee")
        require(stamped(row["signed"], free=row["fee"] == 0, structural=bool(locks.change)), "stamp")
        self._authorize(row, accounts or {}, sessions or {}, self.start)
        row.update(locks=locks, charge=charge)
        return row

    def check_reveal(self, raw, winner, payload, *, accounts=None, sessions=None, height=None, mask=0):
        r = Reader(raw, 65536)
        reveal = read_reveal(r)
        r.finish()
        require(reveal["domain"] == self.domain and winner["attempt"] == self, "opening anchor")
        require(reveal["commit"] == winner["id"] and reveal["author"] == winner["author"], "commit or author")
        require(reveal["payload"] == H("edit-payload", payload) and len(payload) == reveal["length"], "payload")
        opening = self.opening(reveal["author"], reveal["salt"], reveal["payload"])
        require(legacy_hide(opening) == winner["hidden"], "hidden")
        require(not (reveal["signals"] & ~mask), "signals")
        self._authorize(winner, accounts or {}, sessions or {}, height or self.start, reveal)
        return reveal

    @staticmethod
    def _reserve(row, accounts, sessions, h):
        payer, fee = row["payer"], row["fee"]
        if fee:
            require(payer in accounts and accounts[payer].balance >= fee, "payer funds")
            session = row["session"]
            if session and payer == row["author"]:
                sessions[session] = sessions[session].debit(h, fee)
            accounts[payer] = replace(accounts[payer], balance=accounts[payer].balance - fee)

    def admit(self, lists, seed, profile, bounties=None, *, accounts=None, sessions=None, historical_jobs=(), caps=None):
        require(len(lists) == REGISTER, "registration window")
        funds, rings = dict(accounts or {}), dict(sessions or {})
        candidates, ignored = {}, []
        for h, regs in enumerate(lists, self.start):
            require(len(seq(regs, 16)) <= 1048576 and list(regs) == sorted(set(regs)), "registration list")
            for raw in regs:
                try:
                    row = self.check_commit(raw, profile, bounties, accounts=funds, sessions=rings,
                                            historical_jobs=historical_jobs, caps=caps)
                except ValueError:
                    ignored.append(dict(height=h, id=H("commit", raw), reason="invalid-registration"))
                    continue
                rank = self.rank(seed, row["core"])
                row.update(height=h, rank=H("registration-order", rank), preimage=rank)
                if row["core"] in candidates:  # already in (height, complete bytes) order
                    ignored.append(dict(height=h, id=row["id"], reason="duplicate-core"))
                else:
                    candidates[row["core"]] = row
        ordered = sorted(candidates.values(), key=lambda r: (r["height"], r["rank"], r["core"]))
        authors, uses, winners = set(), 0, []
        for row in ordered:
            if row["author"] in authors:
                row["decision"] = "author-already-admitted"
            elif any(row["locks"].conflicts(w["locks"]) for w in winners):
                row["decision"] = "conflicting-write"
            elif len(winners) >= 32 or uses + len(row["locks"]) > 1024:
                row["decision"] = "capacity"
            else:
                try:
                    self._reserve(row, funds, rings, self.start)
                except ValueError:
                    row["decision"] = "capacity"
                    continue
                row["decision"] = "admitted"
                authors.add(row["author"])
                uses += len(row["locks"])
                winners.append(row)
        return winners, ordered, ignored

    def revalidate(self, winners, h, accounts, sessions=None):
        """Keep holes in the sealed order. Charge all survivors, even silent ones."""
        require(self.start + REGISTER + EXAM_DELAY + K + 1 <= h < self.start + TRIAL)
        funds, rings, positions, burn = accounts.copy(), dict(sessions or {}), {}, 0
        for index, row in enumerate(winners):
            require(row["attempt"] == self)
            try:
                self._authorize(row.copy(), funds, rings, h)
                self._reserve(row, funds, rings, h)
            except ValueError:
                continue
            positions[row["id"]] = index
            burn += row["fee"]
        return positions, funds, rings, burn
