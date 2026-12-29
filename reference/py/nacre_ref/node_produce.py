"""Private production for the isolated v7 reference node."""
from contextlib import ExitStack, closing, nullcontext
from dataclasses import dataclass, replace
from io import BytesIO
from sys import getsizeof
from types import MappingProxyType
from weakref import finalize

from . import admission, capacity, consensus, grants, replay
from .consensus import Accepted, Body, Improvement, Pending, V7
from .nbe import H, MAX_U64, MAX_U128, Reader, SpanReader, Z, require, root, seq, u128, varint
from .node_jobs import JobReservation, job_memory
from .node_rows import RowLayout, result_prefix
from .node_stream import ACCEPTED_SUFFIX_BYTES, STREAM_MEMORY, Seekable, Span, _write, local_reservations
from .outcome import Schedule, BASE_ROWS
from .randomx import RandomXError
from .scorer import scorer_definition
from .verification import ItemResult, Policy1ItemTable, item_result_id


@dataclass(frozen=True)
class Template:
    """Fully evaluated body and score proof, bound to one parent and work key."""

    header: consensus.TestHeader
    body: bytes
    payloads: MappingProxyType
    work_key: bytes
    work: int
    charged: int


def prepare(network, parent, producer, *, registrations=(), transactions=(), openings=(), payloads=None,
            mining_key=None, grant_id=None, time_ms=None, staged=None, siblings=None, resources=None,
            cancelled=None):
    """Build the exact ordered candidate privately from signed records and openings.

    An omitted opening has no effect on a new build. The caller chooses the
    survivor sequence and whether to request backing. Local waits and invalid
    candidates unwind the entire attempt.
    """
    if resources is None:
        resources = staged.resources if isinstance(staged, replay._StagedInputs) else local_reservations()
    production = _Production(parent, registrations, transactions, openings, payloads, resources,
                             grant_id is not None, cancelled)
    production.check_cancelled()
    return replay._replay(network, parent, None, production.payloads, producer=producer, time_ms=time_ms,
                          mining_key=mining_key, grant_id=grant_id, staged=staged, siblings=siblings,
                          resources=resources, production=production)


def mine(template, parent, *, start_nonce=0, attempts=None, cancelled=None, current_parent=None):
    """Search the fixed work input. A bounded search can resume at the next nonce."""
    header = template.header
    require(type(start_nonce) is int and 0 <= start_nonce <= MAX_U128, "nonce start")
    remaining = MAX_U128 - start_nonce + 1
    if attempts is not None:
        require(type(attempts) is int and 0 <= attempts <= remaining, "nonce attempts")
        remaining = attempts

    def check(p):
        if cancelled is not None and cancelled():
            raise Pending("production cancelled")
        if p is None or p.id != header.parent or p.height + 1 != header.height:
            raise Pending("stale production parent")
        if consensus.work_key(p.ids, header.height) != template.work_key:
            raise Pending("stale production work key")

    check(parent)
    require(H("block-body", template.body) == header.body_id, "production body commitment")
    if header.bond:
        backing = parent.book.mining_backing(header.producer)
        grants.check_backing(grants.ScoreHeader.decode(header.core, policy=1),
                             header.score_auth, header.bond, backing)
    prefix = header.encode()[:-16]
    for nonce in range(start_nonce, start_nonce + remaining):
        check(current_parent() if current_parent is not None else parent)
        try:
            digest = consensus.work_hash(template.work_key, prefix + u128(nonce))
        except (MemoryError, OSError, RandomXError) as error:
            raise Pending("local production work engine") from error
        if consensus.solves(digest, header.work):
            check(current_parent() if current_parent is not None else parent)
            return replace(header, nonce=nonce)
    return None


class _Production:
    def __init__(self, parent, registrations, transactions, openings, payloads, resources, backed, cancelled):
        self.parent = parent
        self.registrations, self.transactions, self.openings = registrations, transactions, openings
        self.source = {} if payloads is None else payloads
        self.resources, self.cancelled = resources, cancelled
        self.backed = backed
        self.payloads = {}
        self.detached = 0

    def check_cancelled(self):
        if self.cancelled is not None and self.cancelled():
            raise Pending("production cancelled")

    def inputs(self, p, due, activation, contexts, stack):
        """Bound framing and acquire immutable copies of the chosen inputs."""
        for records in (self.registrations, self.transactions, self.openings):
            require(isinstance(records, (tuple, list)), "production record sequence")
        require(not activation or not (self.registrations or self.openings), "transition production")
        require(not self.openings or due is not None, "no due trial")
        scored = bool(self.openings or (activation and activation.candidate is not None))
        self.header_size = consensus.BONDED_HEADER_BYTES if self.backed and scored else consensus.HEADER_BYTES
        require(self.header_size <= p.book.parameter(6, "HeaderBytes"), "header length")
        require(len(self.transactions) <= p.book.parameter(6, "BlockTx"), "transaction count")
        rules = p.controller.rules
        active = p.controller.capacity
        effective = active.for_landing(due.capacity) if self.openings else active
        self.body_cap, self.block_cap = capacity.byte_limits(
            effective, (terms.capacity.registrations for terms in contexts.values()), rules)
        self.payload_cap = capacity.edit_limits(effective, rules).payload
        reg_cap = sum(capacity.scaled(terms.admission.registrations, terms.capacity.registrations, MAX_U64)
                      for terms in contexts.values())
        require(len(self.registrations) <= reg_cap, "registration count")
        if self.openings:
            slots = min(replay.prices(p, effective, terms=due).slots,
                        capacity.scaled(due.admission.winners, due.capacity.registrations, MAX_U64))
            require(len(self.openings) <= slots, "slot count")
            require(all(isinstance(raw, bytes) and len(raw) <= due.admission.reveal_bytes
                        for raw in self.openings), "reveal bytes")
        require(all(isinstance(raw, bytes) for group in (self.registrations, self.transactions) for raw in group),
                "production record bytes")
        raw_size = sum(len(raw) for group in (self.registrations, self.transactions, self.openings) for raw in group)
        require(raw_size <= self.body_cap, "body length")
        stack.enter_context(self.resources.hold(memory=STREAM_MEMORY + 24 * raw_size))
        registrations, transactions = tuple(self.registrations), tuple(self.transactions)
        reg = Reader(seq(registrations, reg_cap))
        parsed = admission.read_registration_list(reg, contexts, p.height + 1, rules=replay.admission_rules(p.book))
        reg.finish()
        require(registrations == tuple(record.encode(replay.admission_rules(p.book).authority_bytes)
                                       for record in parsed), "registration framing")
        transition = H("transition", activation.transition.encode()) if activation else None
        improvement = self.landing(p, due, stack) if self.openings else None
        return Body(registrations, transactions, transition, improvement, parsed_registrations=parsed)

    def landing(self, p, due, stack):
        trial = due.trial
        reveals = tuple(admission.Reveal.decode(raw, due.admission, policy=due.policy) for raw in self.openings)
        self.detached = sum(reveal.length for reveal in reveals)
        require(self.detached <= self.payload_cap, "payload bytes")
        for reveal in reveals:
            if reveal.payload in self.payloads:
                continue
            try:
                source = self.source.get(reveal.payload)
            except (MemoryError, OSError) as error:
                raise Pending("local payload input") from error
            if source is None:
                raise Pending("missing-data")
            if isinstance(source, list):
                if len(source) > reveal.length:
                    raise Pending("payload parts")
                stack.enter_context(self.resources.hold(memory=64 + 8 * len(source)))
                source = tuple(source)
            self.payloads[reveal.payload] = source
        view, draw, (_, ends, _) = replay.context(p, trial)
        claims = tuple(Accepted(raw, 0, 0, 0, Z) for raw in self.openings)
        return Improvement(due.anchor, trial.a, trial.j, trial.s, p.ids[trial.s], draw.seed, view.id, draw.id,
                           ends, root(reveal.commit for reveal in reveals), claims)

    @staticmethod
    def prefix_length(body):
        size = 2 + sum(len(varint(len(records))) + sum(map(len, records))
                       for records in (body.registrations, body.transactions)) + 2
        if body.transition is not None:
            size += 32
        if body.improvement is not None:
            improvement = body.improvement
            size += (184 + 2 + len(varint(len(improvement.ends))) + 32 * (1 + len(improvement.ends))
                     + len(varint(len(improvement.edits)))
                     + sum(len(claim.opening) + ACCEPTED_SUFFIX_BYTES for claim in improvement.edits))
        return size

    def score(self, p, body, pairs, staged, stack, *, settings=None):
        """Spool one canonical comparison at a time and bind the actual bytes."""
        schedule = pairs[0].draw.schedule if pairs else Schedule((), BASE_ROWS)
        self.count = consensus.item_total(schedule.rows, len(pairs), 0)
        count = varint(self.count)
        prefix_length = self.prefix_length(body)
        allowed = min(self.body_cap, self.block_cap - self.header_size - self.detached) - prefix_length
        low, high = replay.row_bounds(schedule)
        require(len(count) + len(pairs) * low <= allowed, "production body bytes")
        self.check_cancelled()
        jobs, _, _ = replay.wide_execution(stack, p, schedule, self.resources, staged, settings=settings)
        if not pairs:
            self.rows = None
            return Policy1ItemTable.read(Reader(count), (), 0, root(()), jobs=jobs)
        limit = min(allowed, len(count) + len(pairs) * high)
        file = stack.enter_context(self.resources.temporary(limit))
        source = Seekable(file)
        layout = RowLayout(pairs[0].draw)
        definition = scorer_definition(p.model.profile)
        pairs = tuple(replace(pair, scorer_definition=definition) for pair in pairs)
        _write(file, count)
        end = len(count)

        def ids():
            nonlocal end
            prior_pair, prior_span = None, None
            for pair in pairs:
                start = end
                previous = None if prior_pair is None else (prior_pair, self.read_pair(prior_span, prior_pair))
                prefix = result_prefix(layout, pair.before.id, pair.after.id)
                prior = nullcontext() if previous is None else closing(previous[1])
                with prior, closing(pair.produce(jobs, previous=previous)) as rows:
                    for position in range(layout.rows):
                        self.check_cancelled()
                        item = next(rows, None)
                        require(item is not None and item.position == position, "production row count or order")
                        raw = item.encode(draw=pair.draw)
                        require(end + len(raw) <= limit, "production body bytes")
                        self.seek(file, end)
                        _write(file, raw)
                        end += len(raw)
                        yield item_result_id(prefix, raw)
                        del raw, item
                    require(next(rows, None) is None, "extra production row")
                prior_pair, prior_span = pair, self.span(source, start, end - start)

        with closing(ids()) as stream:
            expected = root(stream)
        self.rows = self.span(source, 0, end)
        return Policy1ItemTable.read(SpanReader(self.rows, end), pairs, self.count, expected, jobs=jobs)

    def span(self, source, start, length):
        return Span(source, start, length, self.resources.chunk_bytes, self.resources)

    @staticmethod
    def seek(file, position):
        try:
            file.seek(position)
        except (OSError, OverflowError) as error:
            raise Pending("local production seek") from error

    @staticmethod
    def read_pair(span, pair):
        with span.reserve_reader():
            reader = SpanReader(span, span.length)
            for position, (_, _, cap) in enumerate(RowLayout(pair.draw).recipes()):
                with ExitStack() as storage:
                    storage.enter_context(span.resources.hold(memory=job_memory(JobReservation("row", rows=cap))))
                    item = ItemResult.read_bound(reader, pair, position)
                    finalize(item, storage.pop_all().close)
                yield item
            reader.finish()

    def encode(self, body, stack):
        self.check_cancelled()
        length = self.prefix_length(body) + (self.rows.length if self.rows is not None else 1)
        require(length <= min(self.body_cap, self.block_cap - self.header_size - self.detached),
                "production body bytes")
        stack.enter_context(self.resources.hold(memory=STREAM_MEMORY + 3 * length))
        wire = BytesIO()
        wire.write(V7)
        wire.write(seq(body.registrations, MAX_U64))
        wire.write(seq(body.transactions, MAX_U64))
        wire.write(b"\0" if body.transition is None else b"\1" + body.transition)
        wire.write(b"\0" if body.improvement is None else b"\1" + body.improvement.encode())
        if self.rows is None:
            wire.write(b"\0")
        else:
            with self.rows.reserve_reader():
                for chunk in self.rows.chunks():
                    self.check_cancelled()
                    wire.write(chunk)
        require(wire.tell() == length, "production body framing")
        return wire.getvalue()

    def complete(self, header, data, work, *, accounted):
        self.check_cancelled()
        memory = STREAM_MEMORY + getsizeof(data)
        for value in self.payloads.values():
            memory += getsizeof(value)
            if isinstance(value, tuple):
                memory += sum(map(getsizeof, value))
        with ExitStack() as storage:
            storage.enter_context(self.resources.hold(memory=memory))
            result = Template(header, data, MappingProxyType(self.payloads),
                              consensus.work_key(self.parent.ids, header.height), work, accounted)
            finalize(result, storage.pop_all().close)
            return result
