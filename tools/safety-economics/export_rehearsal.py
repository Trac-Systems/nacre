#!/usr/bin/env python3
"""Export a public founding rehearsal to the offline money measurement schema."""

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

REQUIRED_FILES = ("prefix", "blocks", "inclusion")
OPTIONAL_FILES = ("resources", "wallet")
COSTS = ("joules", "cpu_seconds", "gpu_seconds", "bytes", "storage_byte_blocks")
DEFAULT = (100, 2500, 1000000, 2000000, 4000000, 1000000)
WINDOW, MATURITY, TRIAL_BLOCKS = 2016, 100, 18
BLOCK_PAY, PRODUCER_DIVISOR = 25000000, 8
FEE_TARGET, BASE_MAX, WORK_DIVISOR = 8388608, 1000000000000, 1000000
MONEY_START = dict(improvements=0, supply=0, epoch_supply=0, tail=False, base=1)
ROLE_ALIASES = {"repair author": "repair-author", "second reporter": "enrollment"}


def read_traces(path):
    root = path.resolve()
    if root.name == "private":
        raise ValueError("the trace folder must be public")
    digest = hashlib.sha256()
    tables = {}
    files = []
    for stem in sorted(REQUIRED_FILES + OPTIONAL_FILES):
        file = path / f"{stem}.jsonl"
        if stem in OPTIONAL_FILES and not file.exists():
            tables[stem] = []
            continue
        resolved = file.resolve()
        if resolved.parent != root:
            raise ValueError(f"{file.name} must be public")
        raw = file.read_bytes()
        digest.update(file.name.encode() + b"\0" + hashlib.sha256(raw).digest())
        files.append(file.name)
        rows = tables[stem] = []
        for number, line in enumerate(raw.splitlines(), 1):
            try:
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError("expected an object")
            except ValueError as error:
                raise ValueError(f"{file.name}:{number}: {error}") from error
            rows.append(row)
    return tables, dict(folder=path.name, files=files, sha256=digest.hexdigest())


def main_history(prefix):
    by_id = {}
    tip = None
    for row in prefix:
        previous = by_id.setdefault(row["id"], row)
        if (row["height"], row["parent"]) != (previous["height"], previous["parent"]):
            raise ValueError(f"conflicting ancestry for block {row['id']}")
        if row["branch"] == "main":
            tip = row
    if tip is None:
        raise ValueError("prefix contains no main tip")
    history = []
    while tip["height"] > 1:
        history.append(tip)
        parent = by_id.get(tip["parent"])
        if parent is None or parent["height"] != tip["height"] - 1:
            raise ValueError(f"missing or invalid parent of selected block {tip['id']}")
        tip = parent
    if tip["height"] != 1:
        raise ValueError("expected a rehearsal history from genesis")
    return [tip, *reversed(history)]


def role(label):
    return ROLE_ALIASES.get(label, label)


def occurrence(row):
    return row["branch"], row["id"]


class Wire:
    """Read the fields omitted from older trace rows, without authenticating the wire."""

    def __init__(self, value):
        self.data = bytes.fromhex(value)
        self.pos = 0

    def take(self, length):
        end = self.pos + length
        if end > len(self.data):
            raise ValueError("truncated public wire record")
        value = self.data[self.pos:end]
        self.pos = end
        return value

    def uint(self, size):
        return int.from_bytes(self.take(size), "little")

    def tag(self, count):
        value = self.uint(1)
        if value >= count:
            raise ValueError("unsupported public wire tag")
        return value

    def version(self, expected):
        if self.uint(2) != expected:
            raise ValueError(f"expected public wire version {expected}")

    def count(self, maximum):
        value = 0
        for shift in range(0, 70, 7):
            byte = self.uint(1)
            value |= (byte & 127) << shift
            if byte < 128 and value <= maximum:
                return value
            if byte < 128:
                break
        raise ValueError("public wire count exceeds its bound")

    def blob(self, maximum):
        self.take(self.count(maximum))

    def option(self, read):
        return read() if self.tag(2) else None

    def account(self):
        return self.take(32).hex()


@dataclass
class Registration:
    author: str
    payer: str
    start: int
    fee: int
    pledge: int
    repair_only: bool
    size: int


def read_registration(wire):
    """Frame the founding commitment and its declaration from spec 06."""
    begin = wire.pos
    wire.version(8)
    wire.take(8 + 32)  # Network and anchor
    start = wire.uint(8)
    wire.take(8 + 32 * 2)  # Trial, rules and pool
    author, payer = wire.account(), wire.account()
    wire.take(32)  # Hidden payload ID
    for _ in range(2):
        wire.option(wire.account)  # Bounty and expected result
    wire.version(2)
    wire.take(1 + 8)  # Rebase flag and height
    for _ in range(wire.count(65536)):
        change = wire.tag(7)
        if change == 3:  # Add layer
            continue
        if change == 6:  # Grow
            wire.take(1)
            wire.option(lambda: None if wire.tag(2) else wire.take(4))
        elif change != 5 and not wire.tag(2):  # Non-Clear changes identify a layer or MTP
            wire.take(4)
        wire.take(4)
    for _ in range(wire.count(131072)):
        wire.take(1 + 8)  # Use mode and tensor
        wire.option(lambda: wire.take(4))  # Slot
        wire.take(8 * wire.count(3) + 8)  # Axes and expected value
    fee, pledge, repair = wire.uint(16), wire.uint(16), bool(wire.tag(2))
    wire.take(8)  # Stamp
    wire.blob(32768)
    wire.option(lambda: wire.blob(32768))
    wire.blob(32768)
    return Registration(author, payer, start, fee, pledge, repair, wire.pos - begin)


def skip_rule(wire, recovery=True):
    """Frame the public authorization rule from spec 09."""
    key_sizes = (1984, 64, 33)

    def skip_key():
        wire.take(key_sizes[wire.tag(3)])

    kind = wire.tag(3 if recovery else 2)
    if kind == 0:
        skip_key()
    elif kind == 1:
        wire.take(2)
        for _ in range(wire.count(3)):
            skip_key()
            wire.take(2)
    else:
        skip_rule(wire, recovery=False)
        skip_rule(wire, recovery=False)
        wire.take(4)


def skip_witness(wire):
    for _ in range(wire.count(16)):
        kind = wire.tag(4)
        if kind < 2:
            wire.take((3373, 7920)[kind])
        elif kind == 2:
            wire.blob(512)
            wire.blob(1024)
            wire.take(64)


@dataclass
class Transaction:
    sender: str
    sponsor: str | None
    limit: int
    tip: int
    until: int
    kind: str
    transfers: list
    target_height: int | None
    commit: str | None
    reservation: str | None
    size: int


def read_target(wire):
    wire.take(8 + 32)  # Network and genesis
    height = wire.uint(8)
    wire.take(32 + 8)  # Landing block and position
    commit = wire.account()
    wire.take(32 * 4)  # Rules, draw and endpoint IDs
    return height, commit


def read_transaction(wire):
    """Frame founding transfers, reservations and openings from spec 08."""
    def participant(sender=False):
        account = wire.account()
        wire.take(2 + 8)  # Lane and nonce
        if sender and wire.tag(3) == 1:
            wire.take(4)
        wire.option(lambda: skip_rule(wire))
        return account

    begin = wire.pos
    wire.version(3)
    wire.version(3)
    wire.take(8)
    sender = participant(sender=True)
    wire.take(16)  # Maximum base rate
    tip, limit, until = wire.uint(16), wire.uint(8), wire.uint(8)
    sponsor = wire.option(participant)
    kind, transfers = "traffic", []
    target_height = commit = reservation = None
    for _ in range(wire.count(64)):
        tag = wire.uint(1)
        if tag == 0:
            to, asset, amount = wire.account(), wire.take(32), wire.uint(16)
            if asset == bytes(32):
                transfers.append((to, amount))
        elif tag == 58:
            kind = "report_commit"
            target_height, commit = read_target(wire)
            wire.blob(2304)
            wire.take(32)
        elif tag == 59:
            kind = "report_open"
            reservation = wire.account()
            wire.take(32)  # Sealed opening field
            wire.version(1)
            wire.version(1)
            target_height, commit = read_target(wire)
            wire.take(2 + 32)  # Probe class, mode and scenario
            wire.take(4 * wire.count(96))
            wire.option(wire.account)
            for bound in (256, 64, 64):
                wire.take(4 * wire.count(bound))
        else:
            raise ValueError(f"unsupported rehearsal transaction action {tag}")
    wire.blob(256)
    skip_witness(wire)
    wire.option(lambda: skip_witness(wire))
    return Transaction(sender, sponsor, limit, tip, until, kind, transfers, target_height,
                       commit, reservation, wire.pos - begin)


def body_operations(row):
    if "body" not in row:
        return [], []
    wire = Wire(row["body"])
    try:
        wire.version(8)
        registrations = [read_registration(wire) for _ in range(wire.count(8))]
        transactions = [read_transaction(wire) for _ in range(wire.count(65536))]
    except ValueError as error:
        raise ValueError(f"{row['branch']} height {row['height']}: {error}") from error
    return registrations, transactions


def header_producer(header):
    wire = Wire(header)
    wire.version(8)
    wire.take(8 + 32 + 8 + 32 + 8 + 8)  # Network through work
    return wire.account()


def base_fee(base, work):
    """07 Fees: base(x) = ceil(B x / 1000000), one ceiling per bill."""
    return -(-base * work // WORK_DIVISOR)


def fee_work(fee, base):
    """The billed work whose base charge at `base` is `fee`, or None unless exactly one count matches."""
    if fee == 0:
        return 0
    low, high = (fee - 1) * WORK_DIVISOR // base + 1, fee * WORK_DIVISOR // base
    return low if low == high else None


def next_base(base, billed_units):
    if billed_units == FEE_TARGET:
        return base
    change = max(1, base * abs(billed_units - FEE_TARGET) // (8 * FEE_TARGET))
    return min(BASE_MAX, base + change) if billed_units > FEE_TARGET else max(1, base - change)


def counters(row):
    return {key: int(row[key]) for key in COSTS if row.get(key) is not None}


def block_metrics(block):
    return {key: int(block[key]) for key in ("mine_ms", "stage_ms", "body_bytes", "package_bytes")
            if block.get(key) is not None}


def ending_spendable(wallet):
    if "spendable" in wallet:
        return {role(label): int(amount) for label, amount in wallet["spendable"].items()}
    return {role(label): int(account["spendable"])
            for label, account in wallet.get("holdings", {}).get("accounts", {}).items()}


@dataclass
class Block:
    prefix: dict
    money: dict
    registrations: list
    txs: list
    events: list


class Rehearsal:
    def __init__(self, path):
        tables, self.source = read_traces(path)
        self.history = main_history(tables["prefix"])
        self.selected = {row["id"]: occurrence(row) for row in self.history}
        self.horizon = self.history[-1]["height"]
        self.key = dict(run=path.name, seed=0, profile="disposable", branch="main")
        self.attempts = []
        self.sequences = Counter()
        self.blocks = {}
        self.slots = defaultdict(set)
        self.roles = {}
        self.reservations = {}
        self.landings = {}
        self.snapshots = {}
        self.resources = defaultdict(list)

        money = {occurrence(row): row for row in tables["blocks"]}
        for row in tables["prefix"]:
            block_id, branch, height = row["id"], row["branch"], row["height"]
            key = occurrence(row)
            self.slots[branch, height].add(key)
            block = money.get(key)
            if block is None or block["height"] != height:
                raise ValueError(f"missing matching block record for {block_id}")
            if row.get("header"):
                self.roles[header_producer(row["header"])] = role(block["payout"])
            registrations, txs = body_operations(row)
            self.blocks[key] = Block(row, block, registrations, txs, [])

        for event in tables["inclusion"]:
            key = self.event_block(event)
            if key is None and not ("omitted" in event or "skipped" in event):
                raise ValueError(f"inclusion row has no block at {event['branch']} height {event['height']}")
            if key is None:
                self.unattached(event, "skipped" if "skipped" in event else "omitted")
            else:
                self.blocks[key].events.append(event)
        for block in self.blocks.values():
            self.register_roles(block)
        for wallet in tables["wallet"]:
            key = self.event_block(wallet)
            if key is not None:
                self.snapshots[key] = wallet
        for event in tables["resources"]:
            self.resources[self.event_block(event)].append(event)

    def event_block(self, row):
        branch, height = row.get("branch", "main"), row["height"]
        if "block" in row:
            key = branch, row["block"]
            if key not in self.slots[branch, height]:
                raise ValueError(f"unknown {branch} block at height {height}")
            return key
        choices = self.slots[branch, height]
        if len(choices) > 1:
            raise ValueError(f"ambiguous {branch} block at height {height}")
        return next(iter(choices), None)

    def register_roles(self, block):
        labels = {row["tx"]: role(row["role"]) for row in block.events
                  if "tx" in row and "role" in row}
        for event in block.events:
            if "index" in event and block.txs:
                tx = block.txs[event["index"]]
                if event["tx"] in labels:
                    self.roles[tx.sender] = labels[event["tx"]]
                if tx.kind == "report_commit":
                    self.reservations[event["tx"]] = tx.target_height
            if event.get("action") == "registration" and "role" in event:
                matches = [record for record in block.registrations if record.start == event.get("start")]
                if len(matches) == 1:
                    self.roles[matches[0].author] = role(event["role"])

    def actor(self, account):
        return self.roles.get(account, account)

    def attempt(self, source, kind, status, actor, cost_class, **fields):
        source_height = source["height"]
        height = min(source_height, self.horizon)
        sequence = self.sequences[height]
        self.sequences[height] += 1
        row = dict(self.key, height=height, sequence=sequence, kind=kind, status=status,
                   actor=actor, role_group=actor, cost_class=cost_class, costs={},
                   last_observed_height=self.horizon, source_branch=source["branch"],
                   source_height=source_height)
        row.update(fields)
        self.attempts.append(row)
        return row

    def unattached(self, event, status, **fields):
        kind = "enrollment" if "skipped" in event else event.get("kind", "traffic")
        actor = role(event.get("role", event.get("actor", "unrecorded")))
        self.attempt(event, kind, status, actor, kind, reason=event["reason"], costs=counters(event),
                     **({"commit": event["skipped"]} if "skipped" in event else {"offered": event["omitted"]}),
                     **fields)

    def enrollment(self, block, commit_id, commit, detail, skipped, selected):
        event = detail or {}
        actor = self.actor(commit.author) if commit else role(event.get("role", "unrecorded"))
        payer = self.actor(commit.payer) if commit else role(event.get("payer", actor))
        start = commit.start if commit else event.get("start")
        landing = event.get("b", start + TRIAL_BLOCKS - 1 if start is not None else None)
        fee = commit.fee if commit else int(event["fee"]) if "fee" in event else None
        pledge = commit.pledge if commit else int(event["pledge"]) if "pledge" in event else None
        outcome = "skipped" if skipped else "included"
        status = outcome if selected else "orphaned"
        fields = dict(commit=commit_id, payer=payer, landing=landing, commitment_fee=fee,
                      principal=pledge, eligible=True, repair_only=commit.repair_only if commit
                      else event.get("repair_only"), outcome=outcome)
        if fields["repair_only"]:
            fields.update(campaign=commit_id, campaign_kind="repair", mode="standalone")
        if landing is not None:
            fields["unlanded_pledge_return_due"] = landing + 1
        if commit is not None:
            fields["costs"] = {"bytes": commit.size}
        if skipped:
            fields["reason"] = skipped["reason"]
            if fee is not None and pledge is not None and payer == actor and skipped["reason"] == (
                    "one unit short of pledge plus fee"):
                fields["snapshot_headroom"] = pledge - 1
        else:
            wallet = self.snapshots.get(occurrence(block.prefix), {})
            end = ending_spendable(wallet)
            # Enrollment comes after the due credits and offer settlement. With
            # one enrollment in this block its debit is the last author debit.
            if actor in end and pledge is not None and len(block.registrations) <= 1:
                fields["snapshot_headroom"] = end[actor] + pledge
        self.attempt(block.prefix, "enrollment", status, actor, "enrollment",
                     source_block=block.prefix["id"], **fields)

    def transaction(self, block, receipt, detail, selected):
        tx = block.txs[receipt["index"]] if block.txs else None
        tx_id = receipt["tx"]
        actor = self.actor(tx.sender) if tx else role(detail.get("role", receipt.get("role", "unrecorded")))
        fields = dict(tx_id=tx_id, outcome=receipt["outcome"], fee_burn=int(receipt["fee_burned"]))
        units = receipt.get("units", detail.get("units"))
        if units is not None:
            fields["billed_units"] = int(units)
        kind = {"58": "report_commit", "59": "report_open"}.get(detail.get("action"), "traffic")
        if tx:
            kind = tx.kind
            fields.update(payer=self.actor(tx.sponsor) if tx.sponsor else actor,
                          unit_limit=tx.limit, tip=tx.tip, valid_until=tx.until, costs={"bytes": tx.size})
            if kind.startswith("report_"):
                fields.update(commit=tx.commit, reservation=tx.reservation or tx_id, target_height=tx.target_height)
            elif tx.transfers:
                transfers = Counter()
                for recipient, amount in tx.transfers:
                    transfers[self.actor(recipient)] += amount
                    transfers[actor] -= amount
                fields["transfers"] = dict(transfers)
        else:
            for name in ("tip", "unit_limit"):
                if name in receipt:
                    fields[name] = int(receipt[name])

        if kind.startswith("report_"):
            self.filing(block, kind, detail, actor, fields)
        failed = receipt["outcome"].startswith(("Reverted", "Exhausted"))
        status = ("reverted" if failed else "included") if selected else "orphaned"
        return self.attempt(block.prefix, kind, status, actor, "filing" if kind != "traffic" else "traffic",
                            source_block=block.prefix["id"], **fields)

    def filing(self, block, kind, detail, actor, fields):
        for name in ("commit", "reservation"):
            if name in detail:
                fields.setdefault(name, detail[name])
        if kind == "report_commit":
            fields.setdefault("reservation", fields["tx_id"])
        reservation = fields.get("reservation")
        if reservation is not None:
            fields["campaign"] = reservation
        for source, target in (("principal", "principal"), ("expires", "expiry"),
                               ("principal_returned", "principal_returned"), ("principal_burned", "principal_lost"),
                               ("seized", "seized"), ("direct", "direct"), ("burn", "burned"),
                               ("topup", "topup"), ("direct_due", "direct_due")):
            if source in detail:
                fields[target] = int(detail[source])
        if kind == "report_commit":
            wallet = self.snapshots.get(occurrence(block.prefix), {})
            for posted in wallet.get("holdings", {}).get("reservations", []):
                if posted["reservation"] == reservation and posted["posted"] == block.prefix["height"]:
                    end = ending_spendable(wallet)
                    fields["commit"] = posted["commit"]
                    fields["principal"] = int(posted["principal"])
                    if actor in end and len(block.txs) == 1:
                        fields["reporter_headroom"] = end[actor] + fields["principal"]
        else:
            verdict = detail.get("safety")
            if verdict in ("first win", "duplicate", "additional association", "negative"):
                fields["safety"] = verdict
                fields["verdict"] = "negative" if verdict == "negative" else "positive"
                fields["valid_timely"] = True
            parent_id = block.prefix["parent"]
            parent = self.snapshots.get((block.prefix["branch"], parent_id),
                                        self.snapshots.get(self.selected.get(parent_id), {}))
            if verdict == "first win":
                for holding in parent.get("holdings", {}).get("commits", []):
                    if holding["commit"] == fields.get("commit"):
                        fields["unpaid_lots"] = sum(int(lot["unpaid"]) for lot in holding["lots"])
                        fields["pledge_taken"] = int((holding["pledge"] or {}).get("principal", 0))

        target_height = fields.get("target_height", self.reservations.get(reservation))
        if target_height is not None:
            early = block.prefix["height"] <= target_height + WINDOW
            fields["age"] = "early" if early else "late"
            if early:
                fields["cohort"] = "early"
            elif "valid_timely" in fields:
                fields["valid_timely"] = False
        if "payer" in fields:
            fields["sponsor"] = "self" if fields["payer"] == actor else "sponsored"

    def landing(self, block, event, selected):
        repair = event["action"] == "repair landing"
        actor = role(event["role"])
        commit = event["commit"]
        status = "included" if selected else "orphaned"
        block_id = block.prefix["id"]
        key = occurrence(block.prefix)
        fields = {name: int(event[name]) for name in ("lot", "producer_cut", "pledge_return_due",
                  "first_installment_due", "gain") if name in event}
        fields["commit"] = commit
        fields["reward"] = int(event.get("reward", 0))
        contribution = event.get("contribution", 0 if repair else event.get("fund"))
        if contribution is None:
            raise ValueError(f"missing fund contribution at height {block.prefix['height']}")
        fields["contribution"] = int(contribution)
        settlement = {name: fields[name] for name in ("reward", "contribution")}
        if settlement != self.landings.setdefault(key, settlement):
            raise ValueError(f"conflicting landing totals at height {block.prefix['height']}")
        costs = counters(event)
        comparisons = [row for row in self.resources[key] if row["event"] == "landing comparison"]
        for comparison in comparisons:
            costs.update(counters(comparison))
        metrics = dict(costs=costs, comparisons=comparisons)
        self.attempt(block.prefix, "landing", status, actor, "landing", source_block=block_id,
                     **({} if repair else metrics), **fields)
        if repair:
            repair_fields = dict(commit=commit, order_kind=int(event["order_kind"]),
                                 order_sequence=int(event["order"]), amount=int(event["repair_payment"]),
                                 campaign=commit, mode=event.get("mode", "standalone"))
            snapshots = (wallet for key, wallet in self.snapshots.items() if key[0] == block.prefix["branch"])
            for wallet in snapshots:
                for holding in wallet.get("holdings", {}).get("commits", []):
                    if holding["commit"] == commit and holding.get("clearing"):
                        clearing = holding["clearing"]
                        repair_fields.update(episode=clearing["episode"], funding=clearing["funded"])
            if "episode" not in repair_fields:
                raise ValueError(f"repair clearing episode missing at height {block.prefix['height']}")
            self.attempt(block.prefix, "repair", status, actor, "repair", source_block=block_id,
                         **metrics, **repair_fields)

    def block_attempts(self, block):
        block_id = block.prefix["id"]
        selected = self.selected.get(block_id) == occurrence(block.prefix)
        if not selected:
            metrics = block_metrics(block.money)
            costs = {"bytes": metrics["package_bytes"]} if "package_bytes" in metrics else {}
            self.attempt(block.prefix, "traffic", "orphaned", role(block.money["payout"]), "block",
                         operation="block", source_block=block_id, costs=costs, **metrics)
        details = {event["tx"]: event for event in block.events if event.get("action") in ("58", "59")}
        registrations = {event["commit"]: event for event in block.events if event.get("action") == "registration"}
        enrolled = {event["registered"] for event in block.events if "registered" in event} | registrations.keys()
        skipped = {event["skipped"]: event for event in block.events if "skipped" in event}
        known = sorted(enrolled | skipped.keys())
        remaining = block.registrations.copy()
        matched = {}
        for commit_id, detail in registrations.items():
            candidates = [record for record in remaining if record.start == detail.get("start")
                          and self.actor(record.author) == role(detail["role"])]
            if len(candidates) == 1:
                matched[commit_id] = candidates[0]
                remaining.remove(candidates[0])
        unknown = [commit_id for commit_id in known if commit_id not in matched]
        if len(unknown) == len(remaining) == 1:
            matched[unknown.pop()] = remaining.pop()
        for commit_id in known:
            self.enrollment(block, commit_id, matched.get(commit_id), registrations.get(commit_id),
                            skipped.get(commit_id), selected)
        for record in remaining[len(unknown):]:
            self.attempt(block.prefix, "enrollment", "unresolved", self.actor(record.author), "enrollment",
                         source_block=block_id, costs={"bytes": record.size},
                         reason="registration outcome was not recorded")
        receipts = sorted((event for event in block.events if "index" in event), key=lambda event: event["index"])
        if len(receipts) != block.money.get("txs", len(receipts)):
            raise ValueError(f"missing transaction receipt at {block.prefix['branch']} height {block.prefix['height']}")
        for event in receipts:
            detail = details.get(event["tx"], {})
            row = self.transaction(block, event, detail, selected)
            if detail.get("refused_original"):
                # The renewal identifies the original attempt's target. The
                # earlier reservation is the one with the same reporter and commit.
                prior = [candidate for candidate in self.attempts if candidate["kind"] == "report_commit"
                         and candidate["source_branch"] == "main" and candidate["actor"] == row["actor"]
                         and candidate.get("commit") == row.get("commit")]
                links = dict(commit=row["commit"]) if "commit" in row else {}
                if len(prior) == 1 and "reservation" in prior[0]:
                    links.update(campaign=prior[0]["campaign"], reservation=prior[0]["reservation"])
                self.attempt(block.prefix, "report_open", "omitted", role(detail["role"]), "filing",
                             source_block=block_id, reason=detail["refused_original"], **links)
        for event in block.events:
            if event.get("action") in ("landing", "repair landing"):
                self.landing(block, event, selected)
            elif "omitted" in event:
                self.unattached(event, "omitted", source_block=block_id)

    def missing_landings(self):
        for event in self.resources[None]:
            if event["event"] == "landing comparison":
                candidates = [row for row in self.attempts if row["kind"] == "enrollment"
                              and row.get("landing") == event["height"] and row["status"] == "included"]
                fields = {}
                if len(candidates) == 1:
                    candidate = candidates[0]
                    fields.update(commit=candidate["commit"], repair_only=candidate["repair_only"])
                    if candidate["repair_only"]:
                        fields.update(campaign=candidate["campaign"], campaign_kind="repair", mode="standalone")
                actor = candidates[0]["actor"] if fields else "unrecorded"
                cost_class = "repair" if fields.get("repair_only") else "landing"
                self.attempt(event, "landing", "unresolved", actor, cost_class, costs=counters(event),
                             comparisons=[event], reason="comparison recorded without a resulting block", **fields)
        for event in (event for block in self.blocks.values() for event in block.events
                      if event.get("action") == "landing"):
            height = event["height"]
            key = self.event_block(dict(branch="omission-control", height=height))
            if key is not None and not self.blocks[key].money.get("landing"):
                self.attempt(self.blocks[key].prefix, "landing", "omitted", role(event["role"]), "landing",
                             source_block=key[1], commit=event["commit"], reason="opening withheld in control")

    def heights(self):
        rows = []
        base, fund = MONEY_START["base"], 0
        attempts = defaultdict(list)
        maturities = defaultdict(list)
        fundings = defaultdict(list)
        for row in self.attempts:
            if row["status"] in ("included", "reverted"):
                attempts[row["height"]].append(row)
            if row["status"] != "included":
                continue
            if "direct_due" in row and row.get("direct"):
                due = row["direct_due"]
                maturities[due].append(dict(id=row["tx_id"], kind="finder", actor=row["actor"],
                                             amount=row["direct"], height=due))
            if row["kind"] == "repair" and row.get("funding") is not None:
                due = row["funding"]
                fundings[due].append(dict(id=row["commit"], kind="repair", actor=row["actor"],
                                           amount=row["amount"], sequence=row["order_sequence"],
                                           height=due, age=due - row["height"]))
        for source in self.history:
            height, block_id = source["height"], source["id"]
            key = occurrence(source)
            block = self.blocks[key].money
            wallet = self.snapshots.get(key, {})
            holdings = wallet.get("holdings", {})
            landing = self.landings.get(key, {})
            if block.get("landing") and not landing:
                raise ValueError(f"missing landing economics at height {height}")
            units = 0
            transfers = Counter()
            for row in attempts[height]:
                if row["kind"] in ("traffic", "report_commit", "report_open"):
                    billed = row.get("billed_units")
                    if billed is None:
                        # The fee receipt uses the block base rate, including on failure.
                        # Below 1,000,000 per million work one fee covers several work counts.
                        billed = fee_work(row["fee_burn"], base)
                        if billed is None:
                            raise ValueError(f"fee does not reconcile with one work count at the base rate "
                                             f"at height {height}")
                        row["billed_units"] = billed
                    units += billed
                if row["status"] == "included":
                    transfers.update(row.get("transfers", {}))
            live_orders = holdings.get("orders")
            row = dict(self.key, height=height, block=block_id, source_branch=source["branch"],
                       gross=landing.get("reward", 0), producer=role(block["payout"]), base=base, billed_units=units,
                       supply=int(block["supply"]), fund=int(block["fund"]), old_fund=fund,
                       contribution=landing.get("contribution", 0),
                       backlog=None if live_orders is None else sum(not order["canceled"] for order in live_orders),
                       fundings=fundings[height], cancellations=[], maturities=maturities[height], vested=None,
                       ending_spendable=ending_spendable(wallet), resources=self.resources[key],
                       **block_metrics(block))
            if transfers:
                row["external_credits"] = dict(transfers)
            tips = [attempt.get("tip") for attempt in attempts[height]
                    if attempt["kind"] in ("traffic", "report_commit", "report_open")]
            if None not in tips:
                producer_pay = BLOCK_PAY + row["gross"] // PRODUCER_DIVISOR + sum(tips)
                due = height + MATURITY
                row.update(block_pay_due=due, producer_pay=producer_pay)
                maturities[due].append(dict(id=block_id, kind="producer", actor=row["producer"],
                                            amount=producer_pay, height=due))
            if holdings:
                row["observed_holdings"] = holdings
            rows.append(row)
            fund = row["fund"]
            base = next_base(base, units)
        return rows

    def export(self, out):
        for block in self.blocks.values():
            self.block_attempts(block)
        self.missing_landings()
        heights = self.heights()
        run = dict(self.key, first_height=1, last_height=self.horizon, terms=list(DEFAULT),
                   genesis=self.history[0]["parent"], scenario="founding rehearsal", stratum="normal", load="normal",
                   trace_id=self.source["sha256"], initial_balances={}, monetary_start=MONEY_START,
                   operators=[], independent_checks={})
        scenario = dict(provenance="network", source=self.source, date=None, required_strata=["normal"],
                        required_cost_classes=["filing"], cost_rates=None, capital_per_block=None,
                        accepted_targets=None, delayed_gain_limit=None, repeated_gain_limit=None, runs=[run],
                        unmatched_resources=self.resources[None], notes=[
                            "The synthetic control supplies the normal stratum and filing cost class. It supplies "
                            "no cost rates, capital price, accepted targets or delayed and repeated gain limits. "
                            "Those values remain pending.",
                            "Seed zero is a schema label. Collection date and independent operator IDs were not recorded. "
                            "Observed safety terms are the founding defaults.",
                            "Elapsed times are wall-clock observations. Missing physical counters are omitted from costs. "
                            "Block byte counts cover packages and signed-operation byte counts cover their own encoding.",
                            "For observations past the selected tip, height is anchored to the tip and source_height "
                            "retains the original observation height. Empty movement lists contain no recorded events.",
                        ])
        out.mkdir(parents=True, exist_ok=True)
        (out / "scenario.json").write_text(json.dumps(scenario, indent=2) + "\n", encoding="utf-8")
        for name, rows in (("heights", heights), ("attempts", self.attempts)):
            with (out / f"{name}.jsonl").open("w", encoding="utf-8") as file:
                for row in sorted(rows, key=lambda row: (row["height"], row.get("sequence", 0))):
                    file.write(json.dumps(row, sort_keys=True) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("traces", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    try:
        Rehearsal(args.traces).export(args.out)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"export_rehearsal: {error}\n")


if __name__ == "__main__":
    main()
