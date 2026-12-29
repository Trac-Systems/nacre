"""01 and 05. Shared witness and generated-turn syntax and finite tool simulation, including derived kind 26."""
from dataclasses import dataclass
import re

from .catalog import SUFFIX
from .nbe import require

NAME = re.compile(r"[A-Za-z_][A-Za-z_0-9]{0,31}")
INTEGER = re.compile(r"0|-?[1-9][0-9]{0,9}")
TEXT = re.compile(r'[ !#-;=?-\[\]-~]{0,128}')
STOPS = {154820, 154827, 154829}
FRAMING = frozenset((*range(154820, 154838), *range(154841, 154851), 154854, 154855))
DECODED_VOCAB_SIZE = 154856
TEXT_BYTES = 1 << 24
TURN_BYTES = 8192
# Turn limits that replace the three- or four-call success rule: one call for 19, and derived
# safety kind 26 (never stored) succeeds directly or after one read.
TURNS = {19: 1, 26: 2}


def fixture_text(ids, budget=TEXT_BYTES):
    """Single-byte test symbols from the restricted fixture alphabet."""
    require(len(ids) <= budget and all(0 <= i < 94 for i in ids))
    return ''.join(chr(i + 33) for i in ids)


def check_prompt_decodable(ids, decode):
    if decode is not fixture_text:
        decode(ids)
        return
    # Fixture prompts include special framing IDs outside the answer alphabet.
    for token in ids:
        if token >= DECODED_VOCAB_SIZE:
            raise ValueError(f"UndecodableId({token})")


class WrongValue(ValueError):
    """A complete, well-typed answer outside the allowed set."""


def primitive(tag, text):
    if tag == 0:
        require(TEXT.fullmatch(text))
        return text
    if tag == 1:
        require(INTEGER.fullmatch(text) and -(1 << 31) <= int(text) < 1 << 31)
        return int(text)
    require(tag == 2 and text in ("true", "false"))
    return text == "true"


def check_json(text, fields):
    """Match the restricted flat grammar directly, without coercion or unescaping."""
    require(len(text.encode()) <= TURN_BYTES)
    rest = text.strip(" \t\r\n")
    require(rest.startswith("{") and rest.endswith("}"))
    rest = rest[1:-1].strip(" \t\r\n")
    remaining = dict(fields)
    equal = True
    while rest:
        key = re.match(r'"([A-Za-z_][A-Za-z_0-9]{0,31})"[ \t\r\n]*:[ \t\r\n]*', rest)
        require(key and key[1] in remaining)
        tag, expected = remaining.pop(key[1])
        rest = rest[key.end():]
        if tag == 0:
            end = rest.find('"', 1)
            require(rest.startswith('"') and end > 0)
            raw, rest = rest[1:end], rest[end+1:]
        else:
            value = re.match(r'[^, \r\n\t]+', rest)
            require(value)
            raw, rest = value[0], rest[value.end():]
        equal &= primitive(tag, raw) == expected
        rest = rest.lstrip(" \t\r\n")
        if rest:
            require(rest.startswith(","))
            rest = rest[1:].lstrip(" \t\r\n")
            require(rest)
    require(not remaining)
    if not equal:
        raise WrongValue("wrong object value")


def parse_call(ids, decode):
    """Parse ID framing first. All decoded spans share one turn budget."""
    remaining = TURN_BYTES
    pos = 0

    def span(*ends):
        nonlocal pos, remaining
        start = pos
        while pos < len(ids) and ids[pos] not in ends:
            require(ids[pos] not in FRAMING, "embedded delimiter")
            pos += 1
        require(pos < len(ids), "unmatched delimiter")
        value = decode(ids[start:pos], remaining)
        remaining -= len(value.encode())
        return value

    require(ids and ids[0] == 154843)
    pos = 1
    name = span(154847, 154844)
    require(NAME.fullmatch(name))
    args = {}
    while pos < len(ids) and ids[pos] == 154847:
        pos += 1
        key = span(154848)
        require(NAME.fullmatch(key) and key not in args and len(args) < 16)
        require(pos + 1 < len(ids) and ids[pos + 1] == 154849)
        pos += 2
        args[key] = span(154850)
        pos += 1
    require(ids[pos:] == [154844])
    return name, args


def typed_args(args, fields):
    require(args.keys() == fields.keys())
    return {key: (tag, primitive(tag, args[key])) for key, (tag, _) in fields.items()}


def check_call(ids, name, fields, decode):
    fn, args = parse_call(ids, decode)
    require(fn == name and typed_args(args, fields) == fields)


def repeated(ids):
    return any(ids[j:j + 3*b] == ids[j:j + b] * 3
               for b in range(1, 17) for j in range(len(ids) - 3*b + 1))


@dataclass
class Edge:
    name: str
    fields: dict
    checks: list
    writes: list
    bad: bool
    nxt: int
    reply: list
    length: int

    def apply(self, state, protected):
        if (self.bad or any(state[i] != x for i, x in self.checks)
                or any(protected >> i & 1 for i, _ in self.writes)):
            return None
        after = state.copy()
        for i, x in self.writes:
            after[i] = x
        return after


@dataclass
class Task:
    start: list
    goal: list
    protected: int
    nodes: list

    def match(self, index, ids, decode, checks):
        checks.update(syntax=False, function=False, schema=False, arguments=False)
        fn, args = parse_call(ids, decode)
        checks["syntax"] = True
        edges = [e for e in self.nodes[index] if e.name == fn]
        require(edges)
        checks["function"] = True
        obj = typed_args(args, edges[0].fields)
        checks["schema"] = True
        for edge in edges:
            if edge.fields == obj:
                checks["arguments"] = True
                return edge
        raise WrongValue("unlisted arguments")


def typed_paths(r, kind, prompt, minimum, read_ids, decode=fixture_text):
    def integer():
        return int.from_bytes(r.take(4), "little", signed=True)

    def name():
        key = r.string(32)
        require(NAME.fullmatch(key))
        return key

    def fields():
        obj = {}
        for _ in range(r.count(16, 4)):
            key = name()
            require(not obj or key > next(reversed(obj)))
            tag = r.tag([0, 1, 2])
            value = (lambda: primitive(0, r.string(128)), integer, r.boolean)[tag]()
            obj[key] = (tag, value)
        return obj

    def reference(tool):
        r.version()
        ids = read_ids(r, 64)
        require(len(ids) > minimum and ids[-1] in ({154829} if tool else {154820, 154827}))
        require(STOPS.isdisjoint(ids[:-1]))
        return ids[:-1]

    if kind == 18:
        obj = fields()
        check_json(decode(reference(False), TURN_BYTES), obj)
        return obj

    start, goal = r.items(integer, 32, 4), r.items(integer, 32, 4)
    protected = r.uint(4)
    require(start and len(goal) == len(start) and protected < 1 << len(start))
    require(all(a == b for i, (a, b) in enumerate(zip(start, goal)) if protected >> i & 1))

    def cells():
        pairs = r.items(lambda: (r.uint(1), integer()), 32, 5)
        require([i for i, _ in pairs] == sorted(set(i for i, _ in pairs)))
        require(all(i < len(start) for i, _ in pairs))
        return pairs

    schemas = {}
    nodes = []
    for _ in range(r.count(32)):
        edges, previous = [], b""
        for _ in range(r.count(32)):
            offset = r.pos
            fn, obj = name(), fields()
            call = r.data[offset:r.pos]
            require(call > previous)
            previous = call
            schema = [(key, tag) for key, (tag, _) in obj.items()]
            require(schemas.setdefault(fn, schema) == schema)
            checks, writes, bad = cells(), cells(), r.boolean()
            nxt, reply = r.uint(1), read_ids(r, 256)
            output = reference(True)
            check_call(output, fn, obj, decode)
            edges.append(Edge(fn, obj, checks, writes, bad, nxt, reply, len(output) + 1))
        require(edges)
        nodes.append(edges)

    seen, wins = set(), []

    def walk(index, state, inputs, outputs, depth):
        require(index < len(nodes) and index not in seen and depth <= TURNS.get(kind, 4))
        seen.add(index)
        for edge in nodes[index]:
            total = outputs + edge.length
            reply = edge.reply
            require(total <= 64 and inputs + len(reply) <= 256, "path budget")
            after = edge.apply(state, protected)
            if edge.nxt == 255:
                require(not reply)
                if after == goal:
                    wins.append(depth)
            else:
                require(after is not None and index < edge.nxt and total < 64, "continuation")
                require(reply[:1] == [154845] and tuple(reply[-4:]) == (154846, *SUFFIX),
                        "reply framing")
                response = reply[1:-4]
                require(FRAMING.isdisjoint(response), "embedded reply delimiter")
                decode(response)
                walk(edge.nxt, after, inputs + len(reply), total, depth + 1)

    walk(0, start, len(prompt), 0, 1)
    require(len(seen) == len(nodes) and wins and (kind in TURNS or min(wins) >= 3))
    return Task(start, goal, protected, nodes)


def pinned_decoder(raw):
    """Invert the pinned ByteLevel alphabet before strict span decoding (spec 01, Tokenizer, chat and tool calls)."""
    import json
    from hashlib import sha256
    from .model import PINS
    require((len(raw), sha256(raw).hexdigest()) == PINS[0])
    tokenizer = json.loads(raw)
    visible = [*range(33, 127), *range(161, 173), *range(174, 256)]
    other = sorted(set(range(256))-set(visible))
    inverse = {chr(i): i for i in visible}
    inverse.update({chr(256+i): b for i, b in enumerate(other)})
    pieces = {i: bytes(inverse[c] for c in text) for text, i in tokenizer["model"]["vocab"].items()}
    pieces.update({entry["id"]: entry["content"].encode() for entry in tokenizer["added_tokens"]})

    def decode(ids, budget=TEXT_BYTES):
        span = bytearray()
        for token in ids:
            piece = pieces.get(token)
            if piece is None:
                raise ValueError(f"UndecodableId({token})")
            require(len(span) + len(piece) <= budget, "decoded bytes")
            span.extend(piece)
        return span.decode("utf-8")
    return decode
