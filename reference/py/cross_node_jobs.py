"""Independent Python side of the cross-check from generated families to node validation.

The Rust differential test starts this script with
`--tokenizer <pinned tokenizer.json>` and uses its standard input and output
as an ephemeral binary channel. Nothing is written to disk. Generated
prompts, picks, witnesses, scripted replies and checker state exist only in
this process's memory and in the parent's, and leave through the pipe only
for the in-memory comparison.

Every request is one opcode byte followed by fixed little-endian fields.
Every reply is a u32 length and that many bytes. The first output is the
banner line. Requests:

* P  seed[32] scale:u32 enabled:u32 levels[32] base:counted M0 M1 M2
     Build the registry, Plan, schedule, Draw 2 and node row layout.
* J  position:u64 replay:u8
     Build the job with recorded picks and words, then replay the sweep
     history with the P-I checker and encode its row with node_rows.
* W  position:u64
     Construct the P-I witness and its negatives and check each case.
* X  comparison:u64 position:u64 raw:counted
     Read one wide row with node_rows and re-encode it.
* S  count:u64 comparisons:u8 root[32] list:u64-counted
     Scan a complete item list with node_rows.scan_items.
* M  fields:u32 (name:counted chunk:u32 raw:counted)*
     Load the actual tiny model from its nonzero fields and reply its ID.
* G  position:u64
     Generate the endpoint with node_jobs and the model's Greedy session.
* C  position:u64 value:u8 history:counted
     Causally check a claimed endpoint with node_jobs.
* T  position:u64
     Reply the P-I witness of a job.
* Q  quit.

Only the generated-family reference (`nacre_ref.families`), the Python node modules and the pinned decoder
are used here. Nothing in this script calls Rust.
"""
import argparse
from array import array
from contextlib import ExitStack, nullcontext
from dataclasses import replace
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace

if __package__:
    from .nacre_ref import node_rows
    from .nacre_ref.consensus import Pending
    from .nacre_ref.families import generate, history
    from .nacre_ref.families.api import (BuildCounters, Counter, InputSink, InvalidCommitment, InvalidRules,
                                     Job, StageCounters)
    from .nacre_ref.families.notation import check_tokenizer_mapping
    from .nacre_ref.families.stream import _IndexedStreams
    from .nacre_ref.families.test_integration import _witness
    from .nacre_ref.families.test_postfix import _witness_text
    from .nacre_ref.exam import Policy1Draw
    from .nacre_ref.guards import pinned_decoder
    from .nacre_ref.model import TINY, Model
    from .nacre_ref.node_jobs import JobExecution
    from .nacre_ref.scorer import SCORER
    from .nacre_ref.nbe import H, Reader, root
    from .nacre_ref.outcome import BASE_ROWS, FACTORS, FamilyNotImplemented, OutcomeDraw, Plan, Registry
    from .nacre_ref.parameters import table
    from .nacre_ref.staging import settings as read_settings
    from .nacre_ref.verification import ItemResult
else:
    from nacre_ref import node_rows
    from nacre_ref.consensus import Pending
    from nacre_ref.families import generate, history
    from nacre_ref.families.api import (BuildCounters, Counter, InputSink, InvalidCommitment, InvalidRules,
                                   Job, StageCounters)
    from nacre_ref.families.notation import check_tokenizer_mapping
    from nacre_ref.families.stream import _IndexedStreams
    from nacre_ref.families.test_integration import _witness
    from nacre_ref.families.test_postfix import _witness_text
    from nacre_ref.exam import Policy1Draw
    from nacre_ref.guards import pinned_decoder
    from nacre_ref.model import TINY, Model
    from nacre_ref.node_jobs import JobExecution
    from nacre_ref.scorer import SCORER
    from nacre_ref.nbe import H, Reader, root
    from nacre_ref.outcome import BASE_ROWS, FACTORS, FamilyNotImplemented, OutcomeDraw, Plan, Registry
    from nacre_ref.parameters import table
    from nacre_ref.staging import settings as read_settings
    from nacre_ref.verification import ItemResult

BANNER = b"\nNACRE-X1-JOBS-1\n"
F = 1 << 32
QUOTAS = (300, 200, 120, 120, 100, 100, 60, 64, 48, 48, 48, 48, 48, 48, 48, 48, 64, 4, 4, 4, 4, 4, 4, 4, 4)
STOP, ALT_STOP, OBSERVATION = 154820, 154827, 154829
THINK_CLOSE = 154842
CALL_OPEN, CALL_CLOSE, VALUE_CLOSE = 154843, 154844, 154850
DIGITS = range(ord("0") - 33, ord("9") - 33 + 1)
FILLER = ord("x") - 33
NONE_U32 = 0xFFFF_FFFF
SETTINGS = read_settings(table(active=True))

# Default sweep histories. A omits the thinking close. B answers "0",
# which can pass for jobs that accept that answer.
SWEEP_A = (STOP,)
SWEEP_B = (THINK_CLOSE, ord("0") - 33, STOP)

# Result classes shared with the Rust differential test. Each identifies
# the first layer that determines the result.
FAIL, PASS, VERDICT, SHAPE, TRUNCATED, EXTENDED, RULES, PENDING, UNSUPPORTED, OTHER = range(10)

# Worked case codes shared with the Rust differential test.
(POSITIVE, CLAIM_FLIP, THINKING, MULTIBYTE_THINKING, BROKEN_UTF8, ALT_STOP_CASE, WRONG_STOP,
 AT_ALLOWANCE, OVER_ALLOWANCE, EXHAUSTED, REPEATED_CLOSE, LAST_TURN_ERROR, TRUNCATED_CASE,
 EXTENDED_CASE, UNSHOWN, INVALID_ACTION, INVALID_ACTION_CONTINUED, EMPTY_ANSWER, NO_CLOSE,
 EXHAUSTED_CONTINUATION, DECODED_AT_LIMIT, DECODED_OVER, BELOW_ALLOWANCE, DECODED_BELOW) = range(24)


def u8(value):
    return struct.pack("<B", value)


def u16(value):
    return struct.pack("<H", value)


def u32(value):
    return struct.pack("<I", value)


def u64(value):
    return struct.pack("<Q", value)


def u128(value):
    return value.to_bytes(16, "little")


def ids_bytes(ids):
    return u32(len(ids)) + array("I", ids).tobytes()


def counted(raw):
    return u32(len(raw)) + raw


def counters_bytes(counters):
    snapshot = counters.snapshot()
    return b"".join(u64(snapshot[counter]) for counter in (
        Counter.WORDS, Counter.SWAP_ENTRIES, Counter.ARITHMETIC_CELLS, Counter.SCALAR_VISITS,
        Counter.INPUT_IDS, Counter.OUTPUT_IDS, Counter.DECODED_BYTES, Counter.TURNS))


class Channel:
    def __init__(self, source, sink):
        self.source, self.sink = source, sink

    def take(self, count):
        raw = self.source.read(count)
        if len(raw) != count:
            raise EOFError("x1 channel closed")
        return raw

    def uint(self, width):
        return int.from_bytes(self.take(width), "little")

    def counted(self, width=4):
        return self.take(self.uint(width))

    def ids(self):
        """A u32 ID count, then that many u32 IDs."""
        return tuple(array("I", self.take(4 * self.uint(4))))

    def reply(self, payload):
        self.sink.write(u32(len(payload)) + payload)
        self.sink.flush()


def require_channel(ok, field):
    if not ok:
        raise ValueError(f"x1 channel {field}")


class RecordingStreams(_IndexedStreams):
    """The P-I draw source with every word and pick in call order.

    Each record is stream:u8, index:u32, range:u64 (0 for a word) and the
    chosen value:u32 (0 for a word). The generator sees the parent's stream.
    """

    __slots__ = ("tape",)

    def __init__(self, job):
        super().__init__(job)
        self.tape = bytearray()

    def word(self, stream, /):
        index = self._take_index(stream)
        self.tape += struct.pack("<BIQI", stream, index, 0, 0)
        return self._key.word(stream, index)

    def _pick(self, stream, index, n):
        value = self._key.pick(stream, index, n)
        self.tape += struct.pack("<BIQI", stream, index, n, value)
        return value


def classify(error):
    if isinstance(error, InvalidCommitment):
        text = str(error)
        if text == "generated history verdict differs":
            return VERDICT
        if text in ("generated history length", "generated history ID range"):
            return SHAPE
        if text == "missing generated history ID":
            return TRUNCATED
        if text == "extra generated history IDs":
            return EXTENDED
        return OTHER
    if isinstance(error, InvalidRules):
        return RULES
    if isinstance(error, FamilyNotImplemented):
        return UNSUPPORTED
    if isinstance(error, Pending):
        return PENDING
    return OTHER


class Panel:
    def __init__(self, seed, scale, enabled, levels, base, models):
        families = tuple(replace(f, enabled=bool(enabled >> f.id & 1)) for f in Registry.launch().families)
        self.registry = Registry(families)
        self.plan = Plan(scale, tuple(levels))
        self.schedule = self.plan.schedule(self.registry)
        self.seed = seed
        outcome = OutcomeDraw(base, self.plan)
        wire = outcome.encode(self.registry)
        kinds = tuple(kind for kind, quota in enumerate(QUOTAS) for _ in range(quota))
        require_channel(len(kinds) == BASE_ROWS, "stored kinds")
        self.draw = Policy1Draw(seed, base[34:66], wire, H("exam-items", wire), self.schedule,
                                tuple((kind, 0, b"") for kind in kinds), (0,) * BASE_ROWS, None)
        self.models = models

    def describe(self):
        out = bytearray(u64(self.schedule.rows) + u64(self.schedule.score_bytes()))
        out += u32(len(self.schedule.bands))
        for band in self.schedule.bands:
            out += (u64(band.family.id) + u16(band.family.generator) + u8(band.family.class_)
                    + u8(band.level) + u16(band.factor) + u32(band.quota) + u64(band.first)
                    + u32(band.input_ids) + u32(band.output_ids) + u32(band.decoded_bytes))
        out += counted(self.plan.encode(self.registry))
        out += self.draw.id + counted(self.draw.wire)
        return bytes(out)

    def job(self, position):
        return Job(self.schedule, self.seed, position, settings=SETTINGS)

    def row(self, comparison, position, ordinal, baseline, child, before, after):
        item = ItemResult(comparison, position, 25, ordinal, (baseline, ()), (child, ()), before, after)
        return node_rows.encode_bound_item(item, self.draw)


def job_header(job):
    key, limits = job.key, job.reservations
    return (u16(key.generator) + u64(key.family) + u8(key.level) + u32(key.ordinal) + u16(job.factor)
            + u8(job.class_) + u32(limits.input_ids) + u32(limits.output_ids) + u32(limits.decoded_bytes)
            + u128(limits.build_work) + u128(limits.check_work) + u32(limits.words) + u32(limits.swap_entries)
            + u32(NONE_U32 if limits.arithmetic_cells is None else limits.arithmetic_cells)
            + u32(NONE_U32 if limits.scalar_visits is None else limits.scalar_visits) + u32(limits.turns))


def build(job):
    streams = RecordingStreams(job)
    prompt = []
    sink = InputSink(job, prompt.extend)
    state = generate(job, streams, sink)
    sink.finish()
    return prompt, state, streams


def check(job, ids, claimed, decode):
    """P-I replay of one claimed history with an echoing Greedy callback.

    The callback returns exactly the claimed ID, so the verdict is the plain
    replay verdict. It exposes the complete causal prefix, including every
    scripted reply. Return class, counters and the IDs consumed after the
    initial prompt.
    """
    counters = StageCounters(job)
    state = SimpleNamespace(prefix=None, index=0)

    def echo(prefix):
        if state.prefix is None:
            state.prefix = prefix._ids
        token = ids[state.index]
        state.index += 1
        return token

    try:
        result = history.replay(job, ids, decode=decode, check_counters=counters,
                                claimed_value=claimed, greedy=echo)
        outcome = PASS if result.value == F else FAIL
    except (InvalidCommitment, InvalidRules, FamilyNotImplemented, Pending) as error:
        outcome = classify(error)
    consumed = () if state.prefix is None else state.prefix
    return outcome, counters, consumed


def job_report(panel, position, replay, decode):
    job = panel.job(position)
    prompt, _, streams = build(job)
    out = bytearray(u8(0) + job_header(job) + counters_bytes(streams.counters))
    out += u32(len(streams.tape) // 17) + streams.tape
    out += ids_bytes(prompt)
    value = 0
    if replay:
        outcome, counters, _ = check(job, SWEEP_B, None, decode)
        require_channel(outcome in (FAIL, PASS), "sweep history verdict")
        value = F if outcome == PASS else 0
        out += u8(outcome) + counters_bytes(counters)
    out += counted(panel.row(1, position, job.key.ordinal, 0, value, SWEEP_A, SWEEP_B))
    return bytes(out)


def graphic(text):
    return tuple(220 if char == " " else ord(char) - 33 for char in text)


def frames(ids):
    """Split a call witness into complete call frames ending at the observation stop."""
    result, start = [], 0
    for index, token in enumerate(ids):
        if token == OBSERVATION:
            result.append(tuple(ids[start:index + 1]))
            start = index + 1
    require_channel(start == len(ids) and result, "call witness frames")
    return result


def changed_digit(frame):
    """Change the last ticket digit before the value close."""
    end = frame.index(VALUE_CLOSE)
    digit = frame[end - 1]
    require_channel(digit in DIGITS, "call ticket digit")
    replacement = DIGITS[0] + (digit - DIGITS[0] + 1) % 10
    return frame[:end - 1] + (replacement,) + frame[end:]


def pad_thinking(turn, count):
    """Insert ordinary thinking bytes before the turn's thinking close."""
    close = turn.index(THINK_CLOSE)
    return turn[:close] + (FILLER,) * count + turn[close:]


def space_thinking(pieces, size):
    """Thinking IDs decoding to exactly size spaces, in pieces of at most 128."""
    return (pieces.runs[128],) * (size // 128) + tuple(
        pieces.runs[1 << bit] for bit in range(7) if size & (1 << bit))


def worked_cases(job, state, witness, pieces):
    """Construct the positive and its negatives as (code, claim, ids) triples."""
    limit = job.reservations.output_ids
    call = job.key.family == 2
    w = tuple(witness)
    lead, tail = pieces.lead, pieces.tail
    turns = frames(w) if call else [w]
    # A turn-one negative of a call history keeps only the first frame, so
    # it ends at its own verdict instead of also being an extended history.
    first = turns[0]
    last = len(w) - len(turns[-1])
    cases = [
        (POSITIVE, F, w),
        (CLAIM_FLIP, 0, w),
        (THINKING, F, graphic("ok so") + w),
        (MULTIBYTE_THINKING, F, (lead, tail) + w),
        (BROKEN_UTF8, 0, (lead,) + first),
        (EXHAUSTED, 0, (FILLER,) * limit),
        (REPEATED_CLOSE, 0, first[:1] + (THINK_CLOSE,) + first[1:]),
        (NO_CLOSE, 0, first[1:]),
        (TRUNCATED_CASE, 0, w[:-1]),
        (EXTENDED_CASE, F, w + (STOP,)),
        (BELOW_ALLOWANCE, F, w[:last] + pad_thinking(turns[-1], limit - len(w) - 1)),
        (AT_ALLOWANCE, F, w[:last] + pad_thinking(turns[-1], limit - len(w))),
        (OVER_ALLOWANCE, F, w[:last] + pad_thinking(turns[-1], limit - len(w) + 1)),
    ]
    if call:
        cases += [
            (WRONG_STOP, 0, w[:-1] + (STOP,)),
            (LAST_TURN_ERROR, 0, w[:last] + changed_digit(turns[-1])),
            (INVALID_ACTION, 0, changed_digit(first)),
            (INVALID_ACTION_CONTINUED, 0, changed_digit(first) + w[len(first):]),
            (EMPTY_ANSWER, 0, (THINK_CLOSE, OBSERVATION)),
            (EXHAUSTED_CONTINUATION, 0, w[:last] + (FILLER,) * (limit - last)),
        ]
    else:
        cases += [
            (ALT_STOP_CASE, F, w[:-1] + (ALT_STOP if w[-1] == STOP else STOP,)),
            (WRONG_STOP, 0, w[:-1] + (OBSERVATION,)),
            # One more decoded byte after the complete answer.
            (LAST_TURN_ERROR, 0, w[:-1] + graphic("0") + w[-1:]),
            (EMPTY_ANSWER, 0, (THINK_CLOSE, w[-1])),
        ]
        # The answer is graphic ASCII or space, one byte per ID. Fill the
        # aggregate 8192f decoded bytes exactly, then by one more byte.
        room = job.reservations.decoded_bytes - (len(w) - 2)
        for code, size, claim in ((DECODED_BELOW, room - 1, F), (DECODED_AT_LIMIT, room, F),
                                  (DECODED_OVER, room + 1, 0)):
            thinking = space_thinking(pieces, size)
            if len(thinking) + len(w) <= limit:
                cases.append((code, claim, thinking + w))
    if job.key.family == 1:
        # Fails only the last unshown row: add one exactly at its first input.
        text = _witness_text(job, state) + f" $0 {state.rows[-1][0][0]} == 1 0 sel +"
        cases.append((UNSHOWN, 0, graphic_answer(text, w[-1])))
    return cases


def graphic_answer(text, stop):
    return (THINK_CLOSE, *graphic(text), stop)


def worked(panel, position, decode, pieces):
    job = panel.job(position)
    prompt, state, _ = build(job)
    witness = _witness(job.key.family)(job, state)
    cases = worked_cases(job, state, witness, pieces)
    out = bytearray(u8(0) + job_header(job) + ids_bytes(prompt) + u8(len(cases)))
    cap = job.reservations.output_ids
    for code, claim, ids in cases:
        outcome, counters, consumed = check(job, ids, claim, decode)
        out += u8(code) + u8(claim == F) + ids_bytes(ids) + u8(outcome) + counters_bytes(counters)
        out += ids_bytes(consumed[len(prompt):])
        # The positive is the baseline. Only histories within the row grammar encode.
        if 1 <= len(ids) <= cap:
            out += counted(panel.row(1, position, job.key.ordinal, F, claim, tuple(witness), ids))
        else:
            out += u32(NONE_U32)
    return bytes(out)


def read_row(panel, comparison, position, raw):
    reader = Reader(raw)
    pair = SimpleNamespace(number=comparison, draw=panel.draw)
    try:
        item = node_rows.read_bound_item(reader, pair, position)
        require_channel(reader.pos == len(raw), "trailing row bytes")
    except ValueError as error:
        return u8(1) + str(error).encode()
    number, position, kind, ordinal, left, right, *histories = item
    before, after = histories if histories else ((), ())
    again = node_rows.encode_bound_item(
        ItemResult(number, position, kind, ordinal, (left[0], tuple(left[1])), (right[0], tuple(right[1])),
                   tuple(before), tuple(after)), panel.draw)
    return u8(0) + counted(again)


def scan(panel, count, comparisons, expected, raw):
    pairs = tuple(SimpleNamespace(number=j + 1, draw=panel.draw,
                                  before=SimpleNamespace(id=panel.models[j]),
                                  after=SimpleNamespace(id=panel.models[j + 1]))
                  for j in range(comparisons))
    try:
        commitments = node_rows.scan_items(Reader(raw), pairs, count, expected)
    except ValueError as error:
        return u8(1) + str(error).encode()
    out = bytearray(u8(0) + u8(len(commitments)))
    for item in commitments:
        out += item.before_scores + item.after_scores + u64(item.start) + u64(item.end)
    return bytes(out)


def byte_pieces(raw):
    """Ordinary IDs for the single bytes c3 and a9 (é) and space runs 1..128."""
    visible = [*range(33, 127), *range(161, 173), *range(174, 256)]
    other = sorted(set(range(256)) - set(visible))
    alphabet = {i: chr(i) for i in visible}
    alphabet.update({b: chr(256 + i) for i, b in enumerate(other)})
    vocab = json.loads(raw)["model"]["vocab"]
    runs = {1 << bit: vocab[alphabet[0x20] * (1 << bit)] for bit in range(8)}
    return SimpleNamespace(lead=vocab[alphabet[0xC3]], tail=vocab[alphabet[0xA9]], runs=runs)


class Models:
    """The current actual model and its node_jobs scorer reservation."""

    def __init__(self, raw_tokenizer):
        self.stack = ExitStack()
        self.jobs = self.stack.enter_context(JobExecution.for_test(
            SETTINGS, tokenizer=raw_tokenizer, reserve=lambda _request: nullcontext()))
        self.scorer = None
        self.scope = None

    def load(self, channel):
        fields = {}
        for _ in range(channel.uint(4)):
            name = channel.counted().decode()
            chunk = channel.uint(4)
            fields[TINY.ordinals[name], chunk] = channel.counted()
        model = Model(TINY, fields)
        if self.scope is not None:
            self.scope.close()
        self.scope = ExitStack()
        self.scorer = self.scope.enter_context(self.jobs.scorer(model, SCORER))
        return model.id

    def generate(self, panel, position):
        (value, _), ids = self.jobs.score_endpoint(panel.draw, position, self.scorer)
        return u8(value == F) + ids_bytes(ids)

    def matches(self, panel, position, value, ids):
        return u8(self.jobs.matches_endpoint(panel.draw, position, self.scorer, (value, []), ids))


def serve(channel, decode, pieces, raw_tokenizer=None):
    panel = None
    models = None
    while True:
        op = channel.take(1)
        if op == b"P":
            seed = channel.take(32)
            scale, enabled = channel.uint(4), channel.uint(4)
            levels = tuple(channel.take(32))
            base = channel.counted()
            models_ids = tuple(channel.take(32) for _ in range(3))
            panel = Panel(seed, scale, enabled, levels, base, models_ids)
            channel.reply(panel.describe())
        elif op == b"J":
            position, replay = channel.uint(8), channel.uint(1)
            channel.reply(job_report(panel, position, replay, decode))
        elif op == b"W":
            channel.reply(worked(panel, channel.uint(8), decode, pieces))
        elif op == b"X":
            comparison, position = channel.uint(8), channel.uint(8)
            channel.reply(read_row(panel, comparison, position, channel.counted()))
        elif op == b"S":
            count, comparisons = channel.uint(8), channel.uint(1)
            expected = channel.take(32)
            channel.reply(scan(panel, count, comparisons, expected, channel.counted(8)))
        elif op == b"T":
            job = panel.job(channel.uint(8))
            _, state, _ = build(job)
            channel.reply(ids_bytes(_witness(job.key.family)(job, state)))
        elif op == b"M":
            if models is None:
                require_channel(raw_tokenizer is not None, "tokenizer for models")
                models = Models(raw_tokenizer)
            channel.reply(models.load(channel))
        elif op == b"G":
            channel.reply(models.generate(panel, channel.uint(8)))
        elif op == b"C":
            position, value = channel.uint(8), channel.uint(1)
            channel.reply(models.matches(panel, position, F if value else 0, channel.ids()))
        elif op == b"Q":
            return
        else:
            raise ValueError(f"x1 channel request {op!r}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tokenizer", type=Path, required=True)
    args = parser.parse_args(argv)
    raw = args.tokenizer.read_bytes()
    decode = pinned_decoder(raw)
    check_tokenizer_mapping(decode)
    out = sys.stdout.buffer
    out.write(BANNER)
    out.flush()
    serve(Channel(sys.stdin.buffer, out), decode, byte_pieces(raw), raw)
    return 0


if __name__ == "__main__":
    sys.exit(main())
