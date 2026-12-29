"""Produce and replay isolated landing suffixes from a checked parent."""

import json
from dataclasses import dataclass, replace
from itertools import count
from pathlib import Path

from .nacre_ref import admission, capacity, node_produce, replay, transactions
from .nacre_ref.catalog import ExamPost, Source, blob_id, synthetic_tokens
from .nacre_ref.consensus import Pending, work_key
from .nacre_ref.edits import Capacity as EditCapacity
from .nacre_ref.nbe import H, Reader, V1, Z, blob, require, root, string, u32, u64
from .nacre_ref.node_stream import PART_BYTES


@dataclass(frozen=True)
class Opening:
    commit: admission.Commitment
    key: object
    salt: bytes
    payload: bytes


def authority(book, key, net, purpose, core, maximum):
    row = book.accounts.get(key.account)
    return Reader(key.authority(net, purpose, core, initial=row is None or row.auth is None)).blob(maximum)


def register(parent, key, edit):
    """Use the actual opening snapshot and freeze the payload before the draw."""
    _, trial, _, starts = replay.start_block(parent, None)
    terms = starts[trial.a]
    require(terms.policy == 1, "active registration required")
    limits = capacity.edit_limits(terms.capacity, terms.capacity_rules)
    edit_capacity = EditCapacity(*terms.capacity)
    payload = edit.payload(capacity=edit_capacity)
    reader = Reader(edit.declaration(parent.height, capacity=edit_capacity))
    declared = admission.Declaration.read(reader, limits)
    reader.finish()
    payload_id = H("edit-payload", payload)
    salt = H("commit-hide", terms.anchor + key.account + payload_id)
    hidden = admission.hide_payload(terms.net, terms.anchor, trial.a, trial.j, key.account, salt,
                                    payload_id, policy=1)
    fee = admission.registration_fee(trial, len(declared.uses), bool(declared.changes), terms.admission)
    draft = admission.Commitment(terms.net, terms.anchor, trial.a, trial.j, terms.rules, terms.pool,
                                 key.account, key.account, hidden, None, None, declared, fee, 0, b"", policy=1)
    bits = terms.admission.stamp_bits
    if declared.changes:
        bits += terms.admission.structure_bits
    if admission.work_only(trial.a, trial.j, terms.admission):
        bits += terms.admission.free_bits
    for stamp in count():
        draft = replace(draft, stamp=stamp)
        if int.from_bytes(H("commit-stamp", draft.core), "big") >> (256 - bits) == 0:
            break
    proof = authority(terms.snapshot, key, draft.net, "commit-sign", draft.core, terms.admission.authority_bytes)
    return Opening(replace(draft, auth=proof), key, salt, payload)


def landing_inputs(parent, openings):
    """Sign only the chosen subsequence for the draw released on this branch."""
    terms = replay.landing(parent)
    require(terms is not None and terms.policy == 1, "active landing required")
    view, draw, _ = replay.context(parent, terms.trial)
    snapshot, *_ = replay.start_block(parent, None)
    order = {row.commit.id: admission.priority(row, draw.seed) for row in parent.registrations}
    reveals, payloads = [], {}
    for item in sorted(openings, key=lambda row: order[row.commit.id]):
        commit = item.commit
        digest = H("edit-payload", item.payload)
        draft = admission.Reveal(terms.net, terms.anchor, terms.trial.a, terms.trial.j, commit.id,
                                 commit.author, draw.id, item.salt, digest, len(item.payload), 0, b"", policy=1)
        proof = authority(snapshot, item.key, terms.net, "reveal-sign", draft.core, terms.admission.authority_bytes)
        reveals.append(replace(draft, auth=proof).encode())
        payloads[digest] = item.payload
    return view, draw, tuple(reveals), payloads


def signed_action(parent, key, action, *, limit=500_000):
    account = parent.book.accounts.get(key.account)
    sender = transactions.Participant(key.account, nonce=account.lanes[0] if account else 0,
                                      initial=key.rule if account is None or account.auth is None else None)
    tx = transactions.Tx(parent.net, sender, (action,), limit, 0, parent.height + 1, policy=parent.column.policy)
    return tx.id, tx.signed(key)


def exam_post(parent):
    """One original stored problem with a seal/open pair for the next start."""
    text, notice, provenance = b"Q" * 167, b"isolated fixture", V1 + b"\0" + string("offline synthetic")
    source = Source("synthetic", "urn:t2:exam", "1", "CC0-1.0", "urn:t2:license", blob_id(notice),
                    blob_id(provenance), blob_id(text), "verbatim")
    post = ExamPost(parent.column.pool, 0, source, text, notice, provenance, synthetic_tokens(text.decode()), 0)
    return post.priced(parent.book.parameter(8, "state_deposit_per_byte"), parent.book.parameter(8, "ExamDeposit"))


def migration_inputs(parent, candidate, transform):
    """Build the exact typed Migration 1 artifact and its source copies."""
    transform_id = H("migration-transform", transform)
    objects = {(16, digest): V1 + blob(raw) for digest, raw in candidate.chunks.items()}
    inventory = root(digest + u32(len(raw)) for digest, raw in sorted(candidate.chunks.items()))
    sizes = [len(candidate.manifest), *(len(raw) for raw in objects.values())]
    artifact = (V1 + parent.rules + candidate.id + transform_id + parent.rules + inventory
                + u64(sum(sizes)) + u64(sum((size + PART_BYTES - 1) // PART_BYTES for size in sizes)) + b"\0")
    artifact_id = H("migration", artifact)
    objects.update({(45, artifact_id): artifact, (46, transform_id): transform, (17, candidate.id): candidate.manifest})
    return artifact_id, objects


def summary(result):
    child = result.child
    header = child.header
    output = dict(height=child.height, state=header.state.hex(), model=child.model.id.hex(),
                  rules=child.rules.hex(), item_root=header.item_root.hex(), rows=header.item_count,
                  target=child.target, gain=header.gain, bond=header.bond, supply=child.supply,
                  minted=result.minted, work=result.work, charged=result.charged,
                  improvements=child.improvements, minimum=child.minimum,
                  delivery_mode=child.delivery_mode, capacity=list(child.controller.capacity),
                  scale=child.outcome_plan().scale if child.outcome_plan() is not None else None)
    if header.item_count:
        output["draw"] = result.table.pairs[0].draw.id.hex()
        output["columns"] = [[column.before_scores.hex(), column.after_scores.hex()]
                             for column in result.table.commitments]
    return output


class LandingArchive:
    """Persist only mined inputs and public replay expectations for a suffix."""

    def __init__(self, path):
        self.path = Path(path)

    def _write(self, name, data):
        path = self.path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            require(path.read_bytes() == data, "archive object copy")
        else:
            path.write_bytes(data)

    @staticmethod
    def _staged_name(kind, digest):
        return f"objects/{kind}/{digest.hex()}.nbe"

    def record(self, header, body, payloads, staged):
        bid = H("block-header", header).hex()
        self._write(f"blocks/{bid}.header", header)
        self._write(f"blocks/{bid}.body", body)
        for digest, parts in payloads.items():
            data = parts if isinstance(parts, bytes) else b"".join(parts)
            self._write(f"payloads/{digest.hex()}.nbe", data)
        for (kind, digest), data in staged.items():
            self._write(self._staged_name(kind, digest), data)
        return dict(id=bid, payloads=sorted(digest.hex() for digest in payloads),
                    staged=sorted((kind, digest.hex()) for kind, digest in staged))

    def finish(self, network, checkpoint, records, *, layout):
        manifest = dict(version=1, source_revision=network.trace["source_revision"],
                        genesis=checkpoint.ids[0].hex(), anchor=checkpoint.id.hex(),
                        anchor_height=checkpoint.height, anchor_state=H("state", checkpoint.state).hex(),
                        layout=layout, blocks=records)
        self._write("archive.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("ascii"))

    def _load(self, entry):
        try:
            return self._read_entry(entry)
        except FileNotFoundError as error:
            raise Pending("missing archived input") from error

    def _read_entry(self, entry):
        bid = bytes.fromhex(entry["id"]).hex()
        payloads = {digest: (self.path / f"payloads/{digest.hex()}.nbe").read_bytes()
                    for digest in map(bytes.fromhex, entry["payloads"])}
        staged = {(kind, digest): (self.path / self._staged_name(kind, digest)).read_bytes()
                  for kind, digest in ((kind, bytes.fromhex(hex_id)) for kind, hex_id in entry["staged"])}
        return replay.ArchivedBlock((self.path / f"blocks/{bid}.header").read_bytes(),
                                    (self.path / f"blocks/{bid}.body").read_bytes(), payloads, staged)

    def wire_sample(self, path, result, openings):
        """Export mined regular bytes for the Rust framing and commitment test."""
        output = LandingArchive(path)
        child = result.child
        parent = child.previous
        terms = replay.landing(parent)
        trial = terms.trial
        draw = result.table.pairs[0].draw
        bid = child.id.hex()
        output._write("landing.header", (self.path / f"blocks/{bid}.header").read_bytes())
        output._write("landing.body", (self.path / f"blocks/{bid}.body").read_bytes())
        output._write("draw.nbe", draw.wire)
        output._write("ordinals.nbe", b"".join(map(u32, draw.ordinals)))
        output._write("ancestry.nbe", b"".join(child.ancestor(h).header.encode()
                                                for h in range(trial.s, child.height)))
        # The hash-work key is an earlier public ancestor, outside this suffix.
        output._write("work-key.nbe", work_key(parent.ids, child.height))
        for item in openings:
            output._write(f"commitments/{item.commit.id.hex()}.nbe", item.commit.encode())
            output._write(f"payloads/{H('edit-payload', item.payload).hex()}.nbe", item.payload)
        metadata = summary(result) | dict(ancestor_model=parent.model.id.hex(), block=bid,
                                          enabled=[family.id for family in terms.registry.enabled])
        output._write("expected.json", (json.dumps(metadata, indent=2, sort_keys=True) + "\n").encode("ascii"))

    def follow(self, network, checkpoint, *, resources=None):
        manifest = json.loads((self.path / "archive.json").read_bytes())
        require((manifest["version"], manifest["source_revision"], manifest["genesis"], manifest["anchor"],
                 manifest["anchor_height"], manifest["anchor_state"])
                == (1, network.trace["source_revision"], checkpoint.ids[0].hex(), checkpoint.id.hex(),
                    checkpoint.height, H("state", checkpoint.state).hex()), "archive boundary")
        entries = {bytes.fromhex(entry["id"]): entry for entry in manifest["blocks"]}
        require(len(entries) == len(manifest["blocks"]), "duplicate archive block")
        follow = replay.BranchIndex.recover(network, checkpoint, entries, lambda bid: self._load(entries[bid]),
                                           resources=resources)
        for bid, entry in entries.items():
            require(bid in follow.results and summary(follow.results[bid]) == entry["expected"],
                    f"archive replay result {bid.hex()}")
        return follow


class Landings:
    """Build a parent-first active suffix, including checked sibling alternatives."""

    def __init__(self, network, checkpoint, producer, archive, *, resources=None):
        self.network, self.checkpoint, self.producer = network, checkpoint, producer
        self.archive, self.records = archive, []
        self.index = replay.BranchIndex(checkpoint, resources=resources)

    def block(self, parent, *, transactions=(), registrations=(), openings=(), staged=None,
              mining_key=None, grant_id=None):
        if openings:
            _, _, reveals, payloads = landing_inputs(parent, openings)
        else:
            reveals, payloads = (), {}
        staged = {} if staged is None else staged
        time_ms = parent.times[-1] + parent.book.parameter(6, "BlockMillis")
        template = node_produce.prepare(self.network, parent, self.producer, registrations=registrations,
                                        transactions=transactions, openings=reveals, payloads=payloads, staged=staged,
                                        time_ms=time_ms, resources=self.index.resources,
                                        mining_key=mining_key, grant_id=grant_id)
        header = node_produce.mine(template, parent).encode()
        result = self.index.stage(self.network, parent, template.body, template.payloads, header=header,
                                  staged=staged, all_items=True)
        entry = self.archive.record(header, template.body, template.payloads, staged)
        self.records.append(dict(entry, expected=summary(result)))
        return result

    def until(self, parent, height):
        require(height >= parent.height, "archive height order")
        while parent.height < height:
            parent = self.block(parent).child
        return parent

    def finish(self, *, layout):
        self.archive.finish(self.network, self.checkpoint, self.records, layout=layout)
