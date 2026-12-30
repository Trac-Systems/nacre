"""Verify the disposable trace sets by source revision.

Rebuild the prepared profile from the 17 source files and compare all four JSON files.
The reconstruction shares the pinned RandomX engine binding with the producer.
"""
import argparse
import base64
import hashlib
import json
import math
import re
import struct
from collections import Counter
from decimal import Decimal, localcontext
from fractions import Fraction
from functools import lru_cache
from itertools import count
from pathlib import Path
from time import monotonic
from types import SimpleNamespace as Record

from blake3 import blake3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dilithium_py.ml_dsa import ML_DSA_65
from nacre_ref.randomx import LightVm
from nacre_ref.trace_paths import definition_document, trace_dir

SPEC = Path(__file__).resolve().parents[2] / "spec"
DOCS = [definition_document(i) for i in range(16)]
# The owner table follows the current 06; the trace keeps its earlier 06 definition bytes.
TABLE_06 = (SPEC / "06-consensus.md").read_bytes()
DOCUMENT = (SPEC / "README.md").read_bytes()
NET = bytes.fromhex("4e54310000000000")
START = 1800000000000
ZERO = bytes(32)
V1, V2, V6, NO, YES = b"\1\0", b"\2\0", b"\6\0", b"\0", b"\1"
PUZZLE = {"InitialWork": 8, "WorkMin": 1, "Segments": 4, "Steps": 32, "StampBits": 8, "FreeBits": 1}
QUOTA = [300, 200, 120, 120, 100, 100, 60, 64] + [48]*8 + [64] + [4]*8
F = 2**32
SCALE = 2**30
VOCAB = 154880
SEED = bytes(range(32))
CELLS = 5020566
MILESTONES = [1, 12960, 14977, 52560, 841537, 1051200, 5256000]
BLOCK_PAY = 25000000


def pack(fmt, *args):
    return struct.pack("<" + fmt, *args)


def wide(n):
    return n.to_bytes(16, "little")


def size(n):
    return bytes([n]) if n < 128 else bytes([128 | (n % 128)]) + size(n >> 7)


def field(data):
    raw = data.encode() if isinstance(data, str) else data
    return size(len(raw)) + raw


def items(data):
    rows = list(data)
    return size(len(rows)) + b"".join(rows)


def ids(data):
    return size(len(data)) + pack(f"{len(data)}I", *data)


def digest(tag, data, n=32):
    return blake3(data, derive_key_context="nacre/v1/" + tag).digest(length=n)


def first_word(data):
    return struct.unpack_from("<Q", data)[0]


class Output:
    """The order of first appearance is part of the JSON fixture convention."""
    def __init__(self):
        self.objects = {}

    def add(self, name, data, domain=None, skip=0, **inputs):
        prefix = b""
        if isinstance(domain, int):
            prefix, domain = pack("HB", 1, domain), "transport-object"
        if domain is None:
            domain = "t1/" + name
        key = digest(domain, prefix + data[skip:])
        entry = dict(type=name, nbe=data, tag=domain, id=key, inputs=inputs)
        if prefix:
            entry["prefix"] = prefix
        if skip:
            entry["skip"] = skip
        assert self.objects.setdefault((name, key), entry)["nbe"] == data
        return key

    def export(self, **fields):
        return dict(objects=list(self.objects.values()), **fields)


def parameters(*, active=False):
    """Rebuild the owner rows and both hashes independently of the hex file."""
    book = TABLE_06.decode()
    rows = {}
    counts = Counter()

    def insert(i, name, value, low, high, unit):
        key = bytes([i]) + field(name)
        assert key not in rows and low <= value <= high
        rows[key] = (value, wide(low) + wide(high) + field(unit))
        counts[i] += 1

    for name, value, lo, hi, unit in re.findall(
            r"^\| 05 \| (\w+) \| (\d+) \| (\d+) \| (\d+) \| (\S+) \|$", book, re.M):
        insert(5, name, int(value), int(lo), int(hi), unit)
    for i in [4, 6, 7, 8, 9, 10, 14]:
        section = (TABLE_06 if i == 6 else DOCS[i]).decode().split("06 parameters\n" if i == 6 else " Parameters\n")[-1]
        section = section.split("| Name |", 1)[1].split("\n\n")[0]
        units = {}
        if i in (4, 7):
            index = book.split(f"### {i:02} index\n")[1].split("| Unit |")[1].split("\n\n")[0]
            for unit, names in re.findall(r"^\| (\S+) \| (.*) \|$", index, re.M):
                for name, amount in re.findall(r"(\w+) (\d+)", names):
                    units[name] = (int(amount), unit)
        for line in section.splitlines()[2:]:
            name, number, span, unit, *_ = [col.strip() for col in line.split("|")[1:]]
            value = int(number)
            if units:
                expected, unit = units[name]
                assert value == expected
            lo, hi = (map(int, span.split("–")) if "–" in span else (value, value))
            insert(i, name, value, lo, hi, unit)
    delta = book.split("### Policy 1 registry delta", 1)[1]
    for line in delta.split("| Encoded bytes |", 1)[1].splitlines()[2:16]:
        file, name, value, lo, hi, unit, length = [col.strip() for col in line.split("|")[1:-1]]
        assert file == "05"
        if name == "OutcomeEnabled":
            assert value == "0 prepared, 1 active"
            value = int(active)
        insert(5, name, int(value), int(lo), int(hi), unit)
        key = b"\5" + field(name)
        assert len(key) + 16 + len(rows[key][1]) == int(length)
    if active:
        rows[b"\6" + field("Version")] = (7, wide(7) * 2 + field("version"))
        for name, value in (("SampleNumerator", 1), ("SampleDenominator", 32), ("SampleMin", 1)):
            assert rows[b"\6" + field(name)][0] == value
    assert [counts[i] for i in sorted(counts)] == [20, 18, 56, 29, 29, 3, 11, 10]
    assert sum(counts.values()) == 176

    def encode():
        return V1 + items(key + wide(n) + tail for key, (n, tail) in sorted(rows.items()))

    default = encode()
    assert len(default) == 12084 and default[:4] == b"\x01\x00\xb0\x01"
    if not active:
        assert digest("parameters", default).hex() == "33dd59090255bfe5347f25c37812912783b439712d70837ab92cfad835ed3b03"
    for name, n in PUZZLE.items():
        key = b"\6" + field(name)
        rows[key] = (n, rows[key][1])
    tiny = encode()
    assert len(tiny) == len(default)
    if not active:
        assert digest("parameters", tiny).hex() == "4127c1db83e2135c6b1744f766061f4a497fd09b4eaef9fc98107f8b17f03fe7"
    return tiny, sorted(counts)


def rewards():
    peak = 5000000000
    rates = []
    # Decimal is only a search hint. Prove the exact integer root for every epoch.
    with localcontext() as ctx:
        ctx.prec = 48
        multiplier = Decimal(2) ** (Decimal(-6) / 625)
        hint = Decimal(peak)
        for e in range(3358):
            limit = peak**625 >> (6*e)
            n = int(hint)
            while n**625 > limit:
                n -= 1
            while (n+1)**625 <= limit:
                n += 1
            assert n**625 <= limit < (n+1)**625
            rates.append(wide(n))
            hint *= multiplier
    checkpoints = []
    total, tail = 0, False
    for height in range(1, MILESTONES[-1]+1):
        if height <= 12960:
            amount = peak*height // 12960
        elif (height-12961) % 2016 == 0:
            floor = (total + 11*BLOCK_PAY) // 5256000
            decay = int.from_bytes(rates[(height-12961)//2016], "little")
            tail |= decay < floor
            amount = floor if tail else decay
        total += amount + 12*BLOCK_PAY
        if height in MILESTONES:
            assert f"| {height} | {amount} | {total} |" in DOCS[7].decode()
            checkpoints.append(pack("Q", height) + wide(amount) + wide(total))
    raw = (pack("HB", 2, 2) + wide(10**8) + wide(peak) + pack("6Q", 12960, 210000, 2016, 52560, 1, 100)
           + wide(BLOCK_PAY) + pack("Q", 8) + items(rates) + items(checkpoints))
    assert len(raw) == 54118
    assert digest("reward-table", raw).hex() == "69932cb070cb8ddf4b0138e7d831b7dcb4931f97e6451eff7691da60ec65873a"
    return raw


def address(key):
    alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    groups = ["ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".index(c) for c in base64.b32encode(key).decode().rstrip("=")]
    state = 1
    for word in [3]*6 + [0] + [ord(c) & 31 for c in "pnacre"] + groups + [0]*6:
        state = (state << 5) ^ word
        for bit, mask in enumerate([0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]):
            if state & (1 << (30+bit)):
                state ^= mask
        state &= (1 << 30)-1
    checksum = state ^ 0x2bc830a3
    return "pnacre1" + "".join(alphabet[i] for i in groups + [checksum >> n & 31 for n in range(25, -1, -5)])


class Identity:
    def __init__(self, out, role, number):
        ml, ed = (bytes([j])*32 for j in (number, number+1))
        pq, self.private = ML_DSA_65.key_derive(ml)
        self.ed = Ed25519PrivateKey.from_private_bytes(ed)
        self.key = NO + pq + self.ed.public_key().public_bytes_raw()
        self.ref = out.add("PublicKey", self.key, role=role, ml_test_seed=ml, ed_test_seed=ed)
        self.account = out.add("AuthRule", NO+self.key, "account", public_key=self.ref)
        self.info = dict(account=self.account, role=role, ml=ml, ed=ed, address=address(self.account))

    def sign(self, out, purpose, core):
        msg = b"NACRE\1" + NET + field(purpose) + core
        ctx = b"nacre/v1/" + purpose.encode()
        ref = out.add("SigningMessage", msg, context=ctx, digest=core, purpose=purpose, public=self.ref)
        pq = ML_DSA_65.sign(self.private, msg, ctx=ctx, deterministic=True)
        assert ML_DSA_65.verify(self.key[1:-32], msg, pq, ctx=ctx)
        sig = NO + pq + self.ed.sign(msg)
        self.ed.public_key().verify(sig[-64:], msg)
        frame = field(V1 + NO + YES + NO + self.key + YES + sig)
        return frame, out.add("Authority", frame, message=ref, account=self.account, signer="Master")


def cell_move(start, finish, forbidden=False, extra=None):
    assignments = [pack("Bi", 0, finish)]
    if extra:
        assignments.append(pack("Bi", 2, extra))
    return pack("BBi", 1, 0, start) + items(assignments) + bytes([forbidden])


def graded(kind, random):
    """Emit the synthetic ternary tree and solve its unique winning route."""
    languages = ["aa", "bb", "cc", "dd"] if kind == 14 else ["zxx"]*{7: 1, 10: 3, 15: 1}.get(kind, 2)
    alternatives = [base + r % 20 for base, r in zip([2, 25, 48], random)]
    cases, lengths = [], []
    depth = 3 if kind == 7 else 1
    for case, lang in enumerate(languages):
        correct = {(8, 1): 1, (12, 1): 1, (13, 1): 1, (16, 1): 2, (10, 2): 1}.get((kind, case), 0)
        extra = 1+random[13]+correct if kind in (11, 12) else None
        start = int(kind == 9 and case == 1)
        dst = 5+correct
        prompt = [70+kind, 2+case] + [2+x%85 for x in random[3:12]] + alternatives
        prompt += [9 if correct == 2 else 10+dst, 20+start, 2+random[16]%60]
        problem = field(lang)+ids(prompt)
        problem += ids([start, random[12]]+([0] if extra else []))
        problem += ids([dst, random[12]]+([extra] if extra else [])) + pack("I", 2)
        problem += YES + pack("I", alternatives[-1]) if kind == 16 else NO
        nodes = []
        for step in range(depth):
            lengths.append(len(prompt)+3*step)
            branches = []
            for offset in range(3):
                choice = (random[14]+case+step+offset) % 3
                win = choice == (correct+step) % 3
                more = win and step+1 < depth
                before = start if not step else step
                after = (step+1 if more else dst) if win else before
                op = cell_move(before, after, choice == 2 and not win, extra if win else None)
                reply = [step+2, 70+random[15]%10] if more else []
                branches.append(pack("I", alternatives[choice])+op+bytes([step+1 if more else 255])+ids(reply))
            nodes.append(items(branches))
        cases.append(problem+items(nodes))
    # Every option logit is zero. At each depth only one branch can reach success.
    value = F
    for _ in range(depth):
        value = round(Fraction(value, 3))
    checks = {9: [value], 15: [F], 16: [F, F]}.get(kind, [])
    if kind == 15:
        value = F - round(Fraction((F-value)**2, F))
    return items(cases), (value, checks, lengths)


def guard(kind, random):
    tail = [154828, 154841, 154842]
    prompt = [2+r%85 for r in random[:-3]] + tail
    header = ids(prompt) + YES
    if kind == 18:
        text = b'{"x":%d}' % random[0]
        obj = YES + field("x") + pack("Bi", 1, random[0])
        return header + YES + obj + V1 + ids([c-33 for c in text] + [154820])
    if kind in (19, 20):
        depth = {19: 1, 20: 3}[kind]
        initial = ids([0, random[0]]) + ids([depth, random[0]]) + pack("I", 2)
        tree = []
        for i in range(depth):
            call = field(bytes([67+i])) + NO
            suffix = b"\xff\0" if i+1 == depth else bytes([i+1])+ids([154845, 18+i, 154846]+tail)
            ref = V1 + ids([154843, 34+i, 154844, 154829])
            tree.append(YES + call + cell_move(i, i+1) + suffix + ref)
        return header + b"\2" + initial + items(tree)
    answer = prompt[:2] if kind == 24 else [16+d%10 for d in random[1:3]]
    return header + NO + YES + ids(answer)


def catalog(out):
    notice = out.add("Blob", V1+field("Apache-2.0/T1/TEST-ONLY"), "exam-blob", role="fixture marker")
    buckets, refs, data = [], [], []
    families = set()
    for k, n in enumerate(QUOTA):
        records = []
        for j in range(n+1):
            source_input = SEED + pack("BI", k, j)
            length = (167 if k < 6 else 2055) if k <= 6 else (8192 if k == 24 else 32)
            stream = digest("t1-symbols", source_input, length)
            if k <= 6:
                job = [int(x >= 64) if x < 128 else x % 13 + 2 for x in stream]
                raw = bytes(i+33 for i in job)
            elif k < 17:
                body, job = graded(k, stream)
                raw = bytes([k])+body
            else:
                body = guard(k, stream)
                raw, job = bytes([k])+body, stream
            family = out.add("Blob", V1+field(raw), "exam-blob", kind=k, role="original", index=j)
            assert family not in families
            families.add(family)
            meta = out.add("Blob", V1+field(source_input), "exam-blob", kind=k, role="generator input", index=j)
            fields = ["T1", "urn:t1:"+family.hex(), "1", "Apache-2.0", "https://www.apache.org/licenses/LICENSE-2.0"]
            source = V1+b"".join(map(field, fields))+notice+meta+family+field("t1-symbols-v1")
            sid = out.add("Source", source, "exam-source", original=family, provenance=meta, notices=notice)
            if k <= 6:
                body = out.add("Document", V1+YES+sid+family+ids(job), "exam-document", source=sid, rendered=family)
            problem = V2+family+YES+sid+bytes([k])+body
            pid = out.add("Problem", problem, "exam-problem", family=family, source=sid, kind=k,
                          document=body if k <= 6 else None)
            records.append((family+pid, job))
        records.sort()
        data.append(records)
        shard = V2+bytes([k])+items(key for key, _ in records)
        ref = out.add("Shard", shard, "exam-shard", kind=k, problems=[key[32:] for key, _ in records])
        refs.append(ref)
        buckets.append(pack("BIB", k, n+1, 1)+ref)
    suites = out.add("Suites", V2+items(buckets[7:]), "exam-suites", shards=refs[7:])
    pool = out.add("Pool", V2+bytes(3)+items(buckets[:7])+suites, "exam-pool",
                   policy=0, suites=suites, shards=refs[:7], test_seed=SEED)
    assert len(families) == 1569
    return data, pool, suites


def layout():
    """Enumerate the exact 01 tiny profile with explicit fixed shapes."""
    rows = [("embed_tokens.weight", (VOCAB, 16))]
    for layer in range(5):
        if layer == 4:
            rows.extend([("norm.weight", (16,)), ("lm_head.weight", (VOCAB, 16)),
                         ("mtp.enorm.weight", (16,)), ("mtp.hnorm.weight", (16,)),
                         ("mtp.eh_proj.weight", (16, 32))])
        base = f"layers.{layer}." if layer < 4 else "mtp."
        rows.extend((base+s+".weight", (16,)) for s in ("input_layernorm", "post_attention_layernorm"))
        if layer < 4:
            for mixer in ("attn", "ffn"):
                rows.extend((base+"hc_"+mixer+"_"+s, dims) for s, dims in
                            [("fn", (24, 64)), ("base", (24,)), ("scale", (3,))])
        if layer < 3:
            shapes = [(s+"_proj.weight", (16, 16)) for s in "qkv"]
            shapes += [(s+"_conv1d.weight", (16, 1, 4)) for s in "qkv"]
            shapes += [("f_a_proj.weight", (8, 16)), ("f_b_proj.weight", (16, 8)), ("dt_bias", (16,)),
                       ("A_log", (2,)), ("b_proj.weight", (2, 16)), ("g_a_proj.weight", (8, 16)),
                       ("g_b_proj.weight", (16, 8)), ("o_norm.weight", (8,)), ("o_proj.weight", (16, 16))]
        else:
            shapes = [("q_a_proj.weight", (8, 16)), ("q_a_layernorm.weight", (8,)), ("q_b_proj.weight", (16, 8)),
                      ("kv_a_proj_with_mqa.weight", (8, 16)), ("kv_a_layernorm.weight", (8,)),
                      ("kv_b_proj.weight", (32, 8)), ("o_proj.weight", (16, 16)),
                      ("indexer.wq_b.weight", (16, 8)), ("indexer.wk.weight", (8, 16)),
                      ("indexer.k_norm.weight", (8,)), ("indexer.k_norm.bias", (8,)),
                      ("indexer.weights_proj.weight", (2, 16)), ("indexer.index_kpool_compress_ape", (4, 8)),
                      ("indexer.index_kpool_compress_gate", (8, 16))]
        rows.extend((base+"self_attn."+s, dims) for s, dims in shapes)
        mlp = base+"mlp."
        if layer:
            rows.extend([(mlp+"gate.weight", (12, 16)), (mlp+"gate.e_score_correction_bias", (12,))])
        parts = ["shared_experts."]+[f"experts.{n}." for n in range(12)] if layer else [""]
        width = 16 if layer else 48
        for part in parts:
            for name in ("gate", "up", "down"):
                rows.append((mlp+part+name+"_proj.weight", (16, width) if name == "down" else (width, 16)))
    rows.append(("mtp.shared_head.norm.weight", (16,)))
    assert len(rows) == 281 and sum(math.prod(shape) for _, shape in rows) == CELLS
    return rows


SHAPES = layout()


def model(ordinal):
    sparse = pack("BIB", 0, 16, 12) + b"".join(pack("IB", i, 1) for i in range(12))
    cfg = pack("BB", 1, 0) + pack("BBIB", 4, 0, 48, 0) + sparse*4
    tensors, replacements, chunks = [], [], {}
    for i, (name, shape) in enumerate(SHAPES):
        parts = []
        total = math.prod(shape)
        for offset in range(0, total, 65536):
            raw = bytearray(4*min(total-offset, 65536))
            changed = ordinal and i in (0, 218, 219) and offset == 0
            if changed:
                for j in range(ordinal):
                    struct.pack_into("<I", raw, 4*j*(1 if i == 218 else 17), 0x3f800000)
            part = digest("chunk", raw)
            parts.append(part)
            if changed:
                chunks[part] = bytes(raw)
                replacements.append(dict(ordinal=i, chunk=0, digest=part))
        tensors.append(field(name)+ids(shape)+items(parts))
    raw = V1+cfg+items(tensors)
    mid = digest("manifest", raw)
    assert len(raw) == 24202
    if ordinal < 2:
        assert mid.hex() in DOCS[2].decode()
    return Record(id=mid, wire=raw, replacements=replacements, chunks=chunks, ordinal=ordinal)


def publish_model(out, m, prior=None):
    out.add("Manifest", m.wire, "manifest", profile=1, zero_other_fields=True, replacements=m.replacements,
            previous=prior.id if prior else None)
    loss = 34150315928 if m.ordinal else 51326602525
    vector = V1 + m.id + NO + ids([0, 0]) + pack("IBBQ", 1, 0, 0, loss)
    return out.add("Vector", vector, "score-vector", model=m.id, ids=[0, 0], first=1)


def sparse(leaves, query=None):
    """Compute one sparse path by partitioning sorted MSB strings at successive depths."""
    def bitstring(key):
        return f"{int.from_bytes(key, 'big'):0256b}"

    terminals = {bitstring(key): key+digest("state-value", value) for key, value in leaves.items()}
    path = bitstring(query) if query else ""

    def build(keys, depth):
        if not keys:
            return ZERO, [], NO
        if len(keys) == 1:
            raw = terminals[keys[0]]
            return digest("state-leaf", raw), [], YES+raw
        left, right = [build([k for k in keys if k[depth] == digit], depth+1) for digit in "01"]
        here, other = (right, left) if path and path[depth] == "1" else (left, right)
        return digest("state-node", left[0]+right[0]), [other[0]]+here[1], here[2]

    root, siblings, terminal = build(sorted(terminals), 0)
    if query is None:
        return root
    value = YES+field(leaves[query]) if query in leaves else NO
    return V1+query+value+items(siblings)+terminal


def make_state(out, parent, upgrade):
    ledger = sparse(parent.leaves)
    state = V2+ledger+wide(CELLS)+wide(parent.supply)+bytes(17)+wide(1)+upgrade
    parent.state = state
    parent.sid = out.add("State", state, "state", ledger=ledger, minimum=CELLS, supply=parent.supply,
                         epoch_supply=0, tail=0, base_rate=1, upgrade=upgrade)


def balances(out, parent, author, changes=()):
    refs = []
    missing = digest("state-key", YES+author)
    assert missing not in parent.leaves
    for key in [*(x["key"] for x in changes), missing]:
        path = sparse(parent.leaves, key)
        leaf = out.add("LedgerProof", path, 53, membership=key != missing, ledger=parent.state[2:34], key=key)
        refs.append(out.add("BalanceProof", V2+parent.id+parent.state+path, 54, block=parent.id,
                            state=parent.sid, leaf=leaf))
    return refs, path


def genesis():
    out = Output()
    roles = ("author-a", "author-b", "producer")
    keys = [Identity(out, role, 2*i+1) for i, role in enumerate(roles)]
    entries, pool, guards = catalog(out)
    definitions = [out.add("FormatDefinition", doc, "format-definition", file=i, encoding="raw UTF-8")
                   for i, doc in enumerate(DOCS)]
    selectors = (8, 3, 5, 6, 7, 8, 8, 8, 8, 8, 9, 8, 8, 8, 5, 8)
    catalog_bytes = items(pack("BH", i, version) + ref
                          for i, (version, ref) in enumerate(zip(selectors, definitions, strict=True)))
    formats = out.add("Formats", V1+catalog_bytes+NO+NO, "formats", definitions=definitions, vm=None, retirement=None)
    spec = out.add("UpgradeSpec", DOCUMENT, "upgrade-spec", encoding="raw UTF-8", source="spec/README.md")
    raw, owners = parameters()
    params = out.add("ParameterTable", raw, "parameters", files=owners, rows=176, test_only=PUZZLE)
    reward = out.add("RewardTable", rewards(), "reward-table", rates=3358, checks=MILESTONES)
    pins = re.findall(rb"\| (\d+) \| \x60([0-9a-f]{64})\x60 \|", DOCS[1])
    tokenizer = V1+NO+b"".join(pack("Q", int(n))+bytes.fromhex(h.decode()) for n, h in pins)
    assert len(tokenizer) == 123
    tok = out.add("Tokenizer", tokenizer, "tokenizer", profile=0, file_pins="01 D3")
    constants = DOCS[3].split(b"ln2 = ", 1)[1].split(b"\x60"*3, 1)[0]
    coeff = V1+pack("27Q", *map(int, re.findall(rb"\d+", constants)))
    coefficients = out.add("Coefficients", coeff, "coefficients", version=1)
    sizes = [2, 8, 16, 32, 128, 256]
    inverse = [round(Decimal(SCALE)/Decimal(i).sqrt()) for i in sizes]
    for n, x in zip(sizes, inverse):
        assert n*(2*x-1)**2 < 4*SCALE**2 < n*(2*x+1)**2
    table = out.add("InverseRoot", V1+pack("6I", *inverse), "inverse-root", n=sizes)
    scorer = out.add("Scorer", V1+coefficients+table+V1+V1, "scorer", coefficients=coefficients,
                     inverse_root=table, arithmetic_version=1, cost_version=1)
    rule = V1+ZERO+spec+formats+params+tok+scorer+pool+guards+reward+NO
    rules = out.add("RuleSet", rule, "rules", predecessor=ZERO, spec_hash=spec, formats=formats, parameters=params,
                    tokenizer=tok, scorer=scorer, pool=pool, guards=guards, reward_table=reward, bridge=None)
    upgrade = out.add("UpgradeState", V1+rules+NO, "upgrade-state", active=rules, proposals=[])
    parent = Record(height=0, model=model(0), leaves={}, supply=0, reset=0, last_target=17180, chainwork=0, time_ms=START)
    vector = publish_model(out, parent.model)
    make_state(out, parent, upgrade)
    data = V1+NET+pack("Q", START)+parent.model.id+parent.sid+rules+params+reward+pool+guards+tok
    fields = dict(zero_model=parent.model.id, initial_state=parent.sid, rules=rules, parameters=params,
                  reward_table=reward, pool=pool, guards=guards, tokenizer=tok)
    parent.id = out.add("Genesis", data, "genesis", net=NET, time_ms=START, **fields)
    revision_input = hashlib.sha256()
    for raw in [DOCUMENT, *DOCS]:
        assert 0 < len(raw) <= 1048576
        raw.decode("utf-8")
        revision_input.update(pack("Q", len(raw)))
        revision_input.update(raw)
    revision = revision_input.digest()
    assert revision.hex() == "8a3fd8df999432949c122f8cfecd65c3e2affd7099f0900560f588757ee02704"
    refs, _ = balances(out, parent, keys[0].account)
    trace = out.export(height=0, block=parent.id, network=NET, profile="T2 disposable nacre-tiny",
                       source_revision=revision, test_only_keys=[k.info for k in keys], puzzle=PUZZLE,
                       seed_coins="ML-DSA-65 test-only zero additional randomness", vector=vector,
                       balance_proofs=refs, ledger=ZERO, supply=0, spendable_subsidy=0, target=17180,
                       chainwork=0, improvements=0, base_rate=1, **fields)
    return Record(keys=keys, catalog=entries, id=parent.id, upgrade=upgrade, mining_seconds=0.0, **fields), parent, trace


def compare(directory, name, expected):
    """Render without importing the producer, and compare before reading any summary."""
    wire = (json.dumps(expected, default=bytes.hex, sort_keys=True, indent=2)+"\n").encode()
    file = directory/(name+".json")
    actual = file.read_bytes()
    if wire != actual:
        offset = next((i for i, (x, y) in enumerate(zip(wire, actual)) if x != y), min(len(wire), len(actual)))
        raise ValueError(f"{name} byte {offset}: expected {wire[max(0, offset-100):offset+100]!r}, "
                         f"got {actual[max(0, offset-100):offset+100]!r}")
    checksum = hashlib.sha256(wire).hexdigest()
    print(name, len(expected["objects"]), len(wire), checksum)
    return f"{checksum}  {name}.json\n"


def edit(out, channel, anchor):
    regs, locks, charges = [], [], []
    for index in (0, 218, 219):
        name, shape = SHAPES[index]
        width = 4*min(math.prod(shape), 65536)
        axes = [[channel, channel+1]]*len(shape)
        regs.append(pack("QB", index, 0) + items(pack("II", *pair) for pair in axes))
        locks.append(dict(tensor=index, slot=None, axes=axes))
        charges.append(dict(tensor=index, chunk=0, name=name, old_bytes=width, new_bytes=width))
    recipe = V1+field("unit-diagonal")+NO+NO+field("none")+field(pack("I", channel))+ZERO+NO+field("t1-test-only")
    payload = V2+b"\2\0"+items(NO+reg+pack("BI", 1, 0x3f800000) for reg in regs)+recipe
    pid = out.add("EditPayload", payload, "edit-payload", channel=channel, value_bits="3f800000",
                  operations="Replace", profile=1)
    uses = items(sorted(YES+reg+pack("Q", anchor) for reg in regs))
    declared = V2+NO+pack("Q", anchor)+NO+uses
    did = out.add("Declaration", declared, "edit-declaration", expected=anchor, payload=pid)
    raw = 2*sum(c["old_bytes"] for c in charges)
    footprint = dict(D=charges, R=[], Cfg=0, raw_bytes=raw, cells=3, products=0, positions=3,
                     declaration_bytes=len(declared), uses=3, structural_cells=0, operations=3,
                     values=3, rank=0, source_cells=0, payload_bytes=len(payload))
    return Record(payload=payload, pid=pid, decl=declared, did=did, locks=locks, charge=footprint)


def panel(out, net, seed, view):
    chunks, jobs = [], []
    for k, n in enumerate(QUOTA):
        def draw(purpose, index, length):
            key = V1+seed+view+pack("BBI", purpose, k, index)
            return first_word(digest("exam-draw", key))*length // (1 << 64)
        remaining = list(range(len(net.catalog[k])))
        for i in range(n):
            pos = draw(0, i, len(remaining))
            ordinal = remaining[pos]
            remaining[pos] = remaining[0]
            del remaining[0]
            key, job = net.catalog[k][ordinal]
            start = 0
            if k < 7:
                start = draw(1, i, 8)
                job = job[start:start+(2048 if k == 6 else 160)]
            chunks.append(pack("BI", k, i)+key+pack("I", start))
            jobs.append((k, i, ordinal, job))
    did = out.add("Draw", V1+seed+view+items(chunks), "exam-items", seed=seed, pool=view,
                  rows=len(jobs))
    return did, jobs


def commitments(out, net, parent, number):
    h = parent.height+1
    domain = V6+NET+parent.id+pack("QQ", h, number)
    change = edit(out, parent.model.ordinal, parent.height)
    signed = []
    for signer in net.keys[:2]:
        a = signer.account
        salt = digest("t1/salt", domain+a+change.pid)
        hidden = out.add("EditOpening", domain+a+salt+change.pid, "commit-hide", anchor=parent.id,
                         trial=number, start=h, author=a, salt=salt, payload=change.pid)
        unsigned = domain+net.rules+net.pool+a+a+hidden+NO+NO+change.decl+wide(0)
        for nonce in count():
            data = unsigned+pack("Q", nonce)
            if int.from_bytes(digest("commit-stamp", data)[:2], "big") < 128:
                break
        stamp = out.add("StampInput", data, "commit-stamp", bits=9, nonce=nonce)
        core = out.add("CommitmentCore", data, "commit-core", net=NET, author=a, payer=a, anchor=parent.id,
                       start=h, trial=number, rules=net.rules, pool=net.pool, hidden=hidden,
                       declaration=change.did, fee=0, bounty=None, expected=None, stamp_digest=stamp)
        proof, ref = signer.sign(out, "commit-sign", core)
        wire = data+proof+NO
        cid = out.add("Commitment", wire, "commit", core=core, authorization=ref, sponsor=None)
        signed.append(Record(signer=signer, wire=wire, core=core, id=cid, hidden=hidden, stamp=nonce, salt=salt))
    return Record(signed=signed, domain=domain, edit=change, anchor=parent.id, j=number, start=h)


def draw_attempt(out, net, a, history):
    signed = list(a.signed)
    s, start, number = a.start+4, a.start, a.j
    draw_block = history[s].id
    draw_input = V1+NET+pack("Q", s)
    initial = out.add("DrawInput", draw_input+draw_block, "draw-input", net=NET, s=s, block=draw_block)
    x, segments = initial, []
    for step in range(128):
        x = digest("draw-step", V1+x)
        if step%32 == 31:
            segments.append(x)
    delay = V1+items(segments)
    proof = out.add("DelayProof", delay, 7, initial=initial, ends=segments, steps_per_end=32)
    seed = out.add("SeedInput", draw_input+x, "seed", net=NET, s=s, final=x)
    ignored = [dict(height=start+1, id=signed[0].id, reason="live turn")]
    for candidate in signed:
        candidate.key = V6+NET+a.anchor+pack("Q", number)+seed+candidate.core
    signed.sort(key=lambda c: (digest("registration-order", c.key), c.core))
    ranking = []
    for j, c in enumerate(signed):
        rank = out.add("RegistrationOrder", c.key, "registration-order", core=c.core, trial=number,
                       anchor=a.anchor, seed=seed)
        ranking.append(dict(core=c.core, height=start, rank=rank, hidden=c.hidden, stamp=c.stamp, id=c.id,
                            author=c.signer.account, bounty=None, declaration=a.edit.did,
                            locks=a.edit.locks, fee=0, decision="omitted" if j else "selected"))
    view = out.add("View", V1+net.pool+NO, "exam-view", base=net.pool, posts=[])
    draw, a.jobs = panel(out, net, seed, view)
    a.winner, a.ends = signed[0], segments
    a.trial = dict(anchor=a.anchor, draw_block=draw_block, delay=proof, seed=seed, view=view, draw=draw,
                   ordered=ranking, ignored=ignored, admitted=[a.winner.id], demand=max(4295, 17180 >> number),
                   registration_root=digest("merkle-leaf", a.winner.id))


def opening(out, a):
    w, trial, change = a.winner, a.trial, a.edit
    data = a.domain+w.id+w.signer.account+trial["draw"]+w.salt+change.pid+pack("QI", len(change.payload), 0)
    core = out.add("RevealCore", data, "reveal-core", anchor=a.anchor, start=a.start,
                   trial=a.j, commit=w.id, author=w.signer.account, draw=trial["draw"], salt=w.salt, payload=change.pid,
                   length=len(change.payload), signals=0)
    auth, ref = w.signer.sign(out, "reveal-sign", core)
    rid = out.add("Reveal", data+auth, "reveal", core=core, authorization=ref)
    return data+auth, rid


def tiny_losses():
    """Solve the zero-sublayer diagonal fixture, with exact rational rounding."""
    constants = DOCS[3].split(b"ln2 = ", 1)[1].split(b"\x60"*3, 1)[0]
    ln2, *coeff = map(int, re.findall(rb"\d+", constants))
    L = 1 << 40

    def polynomial(values, x):
        y = 0
        for c in reversed(values):
            y = c + round(Fraction(y*x, L))
        return y

    def log_loss(total):
        b = total.bit_length()-31
        u = SCALE << b
        z = round(Fraction((total-u)*L, total+u))
        val = polynomial(coeff[13:], round(Fraction(z*z, L)))
        return round(Fraction(b*ln2 + round(Fraction(z*val, L)), 256))

    # Symmetric mixing at zero logits. Eight residual steps, one surviving coordinate.
    mix = SCALE//4+1074
    for _ in range(39):
        mix = round(Fraction(mix*SCALE, 4*mix+1074))
    x = 65536
    for _ in range(8):
        x = round(Fraction(4*x*mix, SCALE))
    divisor = 1+math.isqrt(round(Fraction(x*x, 16))+42950-1)
    peak = round(Fraction(x*65536, divisor))
    shift, t = divmod(-peak * (1 << 24), ln2)
    small = round(Fraction(polynomial(coeff[:13], t), 2**(10-shift)))
    low = log_loss(SCALE+(VOCAB-1)*small)
    uniform = log_loss(SCALE*VOCAB)
    assert (uniform, low, small) == (51326602525, 34150315928, 19675873)
    return uniform, low, low+peak*65536, small


def work(lengths):
    active = sum(math.prod(dims) for name, dims in SHAPES
                 if not name.startswith("mtp.") and not re.search(r"\.experts\.(8|9|10|11)\.", name))
    active -= (VOCAB-1)*16
    base = active + 64*VOCAB + 65536*4 + 4*3*2*8**2
    totals = [0]
    for i in range(1, 8257):
        pools, tail = divmod(i, 4)
        totals.append(totals[-1]+base+36*pools+64*(min(pools, 512)*4+tail))

    def generation(n):
        return 64*totals[n+64]-63*totals[n]

    load = 16384*CELLS + 4096*24202
    assert 2*(load+totals[160]) == 168777127232
    return dict(cold=load, loss=940*totals[160]+60*totals[2048], graded=sum(totals[n] for n in lengths),
                generation=28*generation(256)+4*generation(8192))


def fixture_span(tokens):
    chars = {197: "\t", 198: "\n", 201: "\r", 220: " "}
    if all(t < 94 or t in chars for t in tokens):
        return "".join(chars[t] if t in chars else chr(33+t) for t in tokens)


def call_syntax(response):
    """Recognize well-framed calls independently, even unlisted calls with arguments."""
    if response[0] != 154843 or response[-1] != 154844:
        return None
    parts, tokens = [], []
    for t in response[1:]:
        if t < 154820:
            tokens.append(t)
        else:
            text = fixture_span(tokens)
            if text is None:
                return None
            parts.extend((text, t))
            tokens = []
    # Each pair contributes three more spans and delimiters (including the empty
    # spans between tags), plus the empty span before the next pair or end tag.
    name = r"[A-Za-z_][A-Za-z_0-9]{0,31}"
    if not re.fullmatch(name, parts[0]) or len(parts) > 2+8*16:
        return None
    fn, keys = parts[0], set()
    parts = parts[1:]
    while len(parts) >= 9:
        key = parts[1]
        if (parts[:5] != [154847, key, 154848, "", 154849] or parts[6:8] != [154850, ""]
                or not re.fullmatch(name, key) or key in keys):
            return None
        keys.add(key)
        parts = parts[8:]
    return fn if parts == [154844] else None


def check_guard(out, seed, view, kind, i, stream, ordinal, small):
    """Independently solve the finite synthetic tasks from their source symbols."""
    base = out.add("DrawKey", V1+seed+view+pack("BBI", 2, kind, i), "exam-draw",
                   seed=seed, pool=view, purpose=2, kind=kind, i=i)
    stops = (154820, 154827, 154829)
    left, steps, history = 64, [], []

    def result(failure=None):
        trace = dict(kind=kind, i=i, **steps[0], failure=failure)
        if len(steps) > 1:
            trace["continuations"] = steps[1:]
        return (0 if failure else F, []), trace, history

    for t in range(3 if kind == 20 else 1):
        turn = out.add("Turn", V1+base+bytes([t]), "guard-sample", base=base, t=t) if i % 2 else None
        # The closed-thinking suffix ends every prompt. This fixture uses only the last ID.
        previous, response = 154842, []
        for pos in range(left):
            if turn is None:
                token = previous if previous < ordinal else 0
            else:
                word = first_word(digest("sample", turn+pack("I", pos)))
                if previous >= ordinal:
                    token = word * VOCAB >> 64
                else:
                    b = word*(SCALE+(VOCAB-1)*small) >> 64
                    lo = small*previous
                    token = b//small if b < lo else (previous if b < lo+SCALE else (b-SCALE)//small+1)
            response.append(token)
            if token in stops:
                break
            previous = token
        left -= len(response)
        reason = int(response[-1] not in stops)
        history.extend(response)
        gid = out.add("Generation", ids(response)+bytes([reason]), reason=reason, count=len(response))
        steps.append(dict(seed=turn, generation=gid))
        if reason:
            return result("missing-stop")
        stop = response.pop()
        if not response:
            return result("early-stop")
        if (kind in (19, 20)) != (stop == 154829):
            return result("wrong-stop")
        if kind in (19, 20):
            name = call_syntax(response)
            known = name == chr(67+t)
            match = known and len(response) == 3
            steps[-1]["checks"] = dict(syntax=name is not None, function=known, schema=match, arguments=match)
            if not match:
                return result("format")
            steps[-1]["checks"]["action"] = True
            if kind == 19 or t == 2:
                return result()
            if not left:
                return result("exhausted")
            continue
        if kind == 17 and any(response[j:j+3*b] == 3*response[j:j+b]
                              for b in range(1, 17) for j in range(len(response)-3*b+1)):
            return result("repetition")
        text = fixture_span(response)
        if text is None:
            return result("format")
        if kind == 18:
            match = re.fullmatch(r'\s*\{\s*"x"\s*:\s*(0|-?[1-9][0-9]{0,9})\s*\}\s*', text)
            if not match or not -(1 << 31) <= int(match[1]) < 1 << 31:
                return result("format")
            return result(None if int(match[1]) == stream[0] else "content")
        answer = [2+x%85 for x in stream[:2]] if kind == 24 else [16+x%10 for x in stream[1:3]]
        return result(None if response == answer else "content")


def score_panel(out, net, a, old, new):
    draw, seed = a.trial["draw"], a.trial["seed"]
    view = a.trial["view"]
    neutral, hit, miss, small = tiny_losses()
    columns, receipts, generations, usages, histories = [], [], [], [], []
    for m in (old, new):
        rows, generated, lengths = [], [], []
        endpoint = {}
        pending = Output()
        for k, i, _, job in a.jobs:
            if k < 7:
                pairs = zip(job[-129:-1], job[-128:])
                loss = sum((hit if x == y else miss) if x < m.ordinal else neutral for x, y in pairs)
                rows.append((loss, []))
            elif k < 17:
                result, checks, sizes = job
                rows.append((result, checks))
                lengths.extend(sizes)
            else:
                row, trace, history = check_guard(pending, seed, view, k, i, job, m.ordinal, small)
                endpoint[len(rows)] = history
                rows.append(row)
                generated.append(trace)
        wire = V1+draw+m.id+items(row_bytes(r) for r in rows)
        receipts.append(out.add("Scores", wire, "exam-scores", draw=draw, model=m.id, rows=len(rows)))
        columns.append(rows)
        usages.append(work(lengths))
        for key, record in pending.objects.items():
            out.objects.setdefault(key, record)
        generations.append(generated)
        histories.append(endpoint)
    stats = paired(*columns)
    test = out.add("PairedTest", pack("qQBB", stats["D"], stats["se"], 1, 1),
                   parent=receipts[0], child=receipts[1], draw=draw)
    total = sum(sum(u.values()) for u in usages) + 3*2**30
    assert total == 12017850915456
    scoring = dict(receipts=receipts, comparison=stats, paired_test=test, generation=generations, work=usages,
                   change=3*2**30, total=total, budget=720000000000000, footprint=a.edit.charge)
    return scoring, columns, histories


def paired(left, right):
    endpoints = [dict(L=0, B=0), dict(L=0, B=0)]
    guards, variances, offset = [], [], 0
    for k, n in enumerate(QUOTA):
        pair = []
        for endpoint, column in zip(endpoints, (left, right)):
            group = [([-round(Fraction(v, 128))] if k < 7 else [v])+checks for v, checks in column[offset:offset+n]]
            if k < 17:
                endpoint["L" if k < 7 else "B"] += sum(row[0] for row in group)
            pair.append(group)
        for j in range(len(pair[0][0])):
            margin = 0 if j or k >= 17 else (42949673 if k < 7 else 21474836)
            before, after = [sum(row[j] for row in group) for group in pair]
            assert after+margin*n >= before
            guards.append(dict(kind=k, column=j, n=n, margin=margin, before=before, after=after, passed=True))
        if k < 17:
            changes = [y[0]-x[0] for x, y in zip(*pair)]
            mean = Fraction(sum(changes), n)
            variance = n*sum((x-mean)**2 for x in changes)/(n-1)
            variances.append(math.ceil(variance/(1000 if k < 7 else 2048)**2))
        offset += n
    for e in endpoints:
        e["U"] = round(Fraction(e["L"], 1000)+Fraction(e["B"], 2048))
    gain = endpoints[1]["U"]-endpoints[0]["U"]
    error = 1+math.isqrt(sum(variances)-1)
    assert gain >= 4295+8*error
    return dict(D=gain, se=error, threshold=4295+8*error, guards_pass=True, quality_pass=True, guards=guards,
                variance=variances, before=endpoints[0], after=endpoints[1])


def row_bytes(row):
    value, extra = row
    return pack("QB", value, len(extra))+pack(f"{len(extra)}Q", *extra)


def results(a, old, new, columns, histories, corrupt):
    left, right = columns
    if corrupt:
        v = right[0][0]
        bad = v+1 if round(Fraction(v+1, 128)) == round(Fraction(v, 128)) else v-1
        right = [(bad, [])]+right[1:]
        assert paired(left, right) == paired(*columns)
    rows = [pack("QHBI", 1, j, job[0], job[2])+row_bytes(left[j])+row_bytes(right[j])
            + (ids(histories[0][j])+ids(histories[1][j]) if job[0] >= 17 else b"")
            for j, job in enumerate(a.jobs)]
    context = V2+a.trial["draw"]+old.id+new.id
    hashes = [digest("merkle-leaf", digest("exam-result", context+row)) for row in rows]

    # Split at the highest power of two below n, which promotes an odd tail.
    def subtree(group, proof=None):
        if len(group) == 1:
            return group[0]
        split = 1 << ((len(group)-1).bit_length()-1)
        low = subtree(group[:split], proof)
        high = subtree(group[split:])
        if proof is not None:
            proof.append(high)
        return digest("merkle-node", low+high)

    proof = []
    root = subtree(hashes, proof)
    path = V1+pack("QQ", 0, len(rows))+items(proof)
    return Record(wire=items(rows), first=rows[0], root=root, path=path, result=context+rows[0])


def patch(out, old, new):
    releases, refs = [], []
    for version in [old, new]:
        raw = V1+NET+version.id+pack("Q", version.height)+version.model.id
        releases.append(raw)
        refs.append(out.add("Release", raw, "release", net=NET, block=version.id, height=version.height,
                            model=version.model.id))
    missing = sorted(new.model.chunks.keys() - old.model.chunks.keys())
    data = V1+b"".join(releases)+new.model.wire+items(missing)
    pid = out.add("Patch", data, "patch", source=refs[0], target=refs[1], manifest=new.model.id, missing=missing)
    total = 0
    for key in missing:
        raw = new.model.chunks[key]
        total += len(raw)
        chunk = V1+field(raw)
        assert out.add("Chunk", chunk, "chunk", skip=len(chunk)-len(raw), raw_bytes=len(raw), model=new.model.id) == key
    assert total == 262208
    return dict(patch=pid, missing=missing, transfer_bytes=total)


EMPTY = digest("merkle-empty", b"")
SINGLE = pack("HQQB", 1, 0, 1, 0)


def settle(out, net, old, child_model, a, gain):
    h = old.height + 1
    producer = net.keys[2].account
    gross = 5000000000*child_model.ordinal//12960 if a else 0
    cut = gross//8
    mint = BLOCK_PAY+gross
    producer_pay = BLOCK_PAY+cut
    awards, payout, postings = {producer: producer_pay}, None, []
    new = Record(height=h, model=child_model, supply=old.supply+mint, leaves=old.leaves.copy(),
                 reset=h if a else old.reset, last_target=a.trial["demand"] if a else old.last_target)
    if h > 100:
        # Only the producer appears in the long ordinary-block retarget histories.
        assert not a and child_model.ordinal == 0
        due_credit = digest("state-key", b"\x11"+pack("Q", h)+producer)
        due_event = digest("state-key", b"\x15"+pack("QB", h, 17)+due_credit)
        assert new.leaves.pop(due_credit) == V1+wide(BLOCK_PAY)
        assert new.leaves.pop(due_event) == V1+NO+wide(BLOCK_PAY)+producer
        postings.append((1, producer, NO+wide((h-100)*BLOCK_PAY)+bytes(206)))
    if a:
        author = a.winner.signer.account
        pay = gross-cut
        awards[author] = awards.get(author, 0)+pay
        postings.append((22, a.winner.id, pack("QQ", h, 0)+author+pack("QB", gain, 0)))
        q, remainder = divmod(pay, gain)
        payout = dict(total_gain=gain, q=q, r=remainder, floors=[pay], remainders=[0], extra=0, pay=[pay])
    for account, amount in awards.items():
        maturity = pack("Q", h+100)+account
        due = pack("QB", h+100, 17)+digest("state-key", bytes([17])+maturity)
        postings.extend(((17, maturity, wide(amount)), (21, due, NO+wide(amount)+account)))
    postings.append((23, pack("Q", h), pack("Q", gain)+child_model.id))
    changes = []
    for space, key, body in sorted(postings):
        k = out.add("StateKey", bytes([space])+key, "state-key", space=space, subject=key)
        version = V2 if space == 22 else V1
        value = out.add("StateValue", version+body, "state-value", space=space, key=k, height=h)
        leaf = out.add("StateLeaf", k+value, "state-leaf", key=k, value=value)
        changes.append(dict(space=space, key=k, value=value, leaf=leaf))
        assert space == 1 or k not in new.leaves
        new.leaves[k] = version+body
    make_state(out, new, net.upgrade)
    holdings = sum(int.from_bytes(v[2:], "little") for v in new.leaves.values() if len(v) == 18)
    assert holdings + max(0, h-100)*BLOCK_PAY == new.supply
    return new, dict(mint=mint, gross=gross, block_pay=BLOCK_PAY, producer_pay=producer_pay,
                     payout=payout, bond=0, burned=0, admission=0, tx_units=0, tips=0, base_before=1,
                     base_after=1, ledger=new.state[2:34], changes=changes, opening_supply=old.supply,
                     closing_supply=new.supply)


@lru_cache(maxsize=2)
def engine(key):
    return LightVm(key)


def key_for(history):
    epoch = (len(history)-1)//2048
    return history[max(0, epoch*2048-64)].id


def verify_work(wire, history):
    assert wire[:10] == V6+NET and wire[10:42] == history[0].id, "wrong-branch"
    height, parent, timestamp, work = struct.unpack_from("<Q32sQQ", wire, 42)
    assert height == len(history) and parent == history[-1].id, "wrong-branch"
    prior = med(history, height-1)
    assert prior < timestamp <= prior+14400000, "block time"
    assert work == expected_work(history), "block work"
    assert first_word(engine(key_for(history)).hash(wire)) < 2**64//work, "block work"


def candidate(out, net, history, new, registrations, gain, a=None, table=None, defect=None):
    old = history[-1]
    producer = net.keys[2]
    regs = sorted(c.wire for c in registrations)
    reg_ids = [digest("commit", data) for data in regs]
    data = V6+items(regs)+NO+NO
    if a:
        t = a.trial
        view = net.pool if defect == "wrong view" else t["view"]
        ends = a.ends[:-1]+[ZERO] if defect == "invalid upper step" else a.ends
        data += (YES+a.anchor+pack("QQQ", a.start, a.j, a.start+4)+t["draw_block"]+t["seed"]+view+t["draw"]
                 +V1+items(ends)+t["registration_root"]+YES+a.accepted+table.wire)
        n, item_root = 1544, table.root
    else:
        data += NO+NO
        n, item_root = 0, EMPTY
    body = out.add("BlockBody", data, "block-body", registrations=reg_ids, transactions=[], transition=None,
                   improvement=bool(a), item_count=n)
    package = data + (a.edit.payload if a else b"")
    assert len(package) < 1048576
    parts = digest("merkle-leaf", package)
    header = dict(net=NET, genesis=net.id, height=new.height, parent=old.id, time_ms=new.time_ms, work=new.work,
                  producer=producer.account, rules=net.rules, parameters=net.parameters, pool=net.pool,
                  guards=net.guards, model=new.model.id, state=new.sid, tx_count=0, tx_root=EMPTY,
                  witness_root=EMPTY, receipt_root=EMPTY, item_count=n, item_root=item_root, gain=gain,
                  last_target=new.last_target, improvements=new.model.ordinal, body_id=body, bond=0,
                  package_bytes=len(package), part_root=parts)
    core = (V6+NET+net.id+pack("Q", new.height)+old.id+pack("QQ", new.time_ms, new.work)+producer.account
            +net.rules+net.parameters+net.pool+net.guards+new.model.id+new.sid+pack("I", 0)+EMPTY*3
            +pack("Q", n)+item_root+pack("QQQ", gain, new.last_target, new.model.ordinal)+body
            +pack("Q", len(package))+parts+wide(0))
    assert len(core) == 574
    begin = monotonic()
    vm = engine(key_for(history))
    prefix = core+NO
    for nonce in count():
        wire = prefix+wide(nonce)
        if first_word(vm.hash(wire)) < 2**64//new.work:
            break
    net.mining_seconds += monotonic()-begin
    bid = out.add("BlockHeader", wire, "block-header", core=None, score_auth=None, nonce=nonce, **header)
    return Record(id=bid, wire=wire, data=data, table=table, body=body, regs=reg_ids)


def examples(out, net, history, new, a, good, columns, histories, gain):
    old = history[-1]
    pid = a.edit.pid
    cases = [dict(case="missing bytes", withhold=pid, verdict="pending", reason="missing-data", weight=0),
             dict(case="changed input", payload=pid, append="21", reason="payload hash", weight=0)]
    assert digest("edit-payload", a.edit.payload+b"!") != pid
    for name, reason in [("wrong view", "seed or view"), ("invalid upper step", "delay end")]:
        invalid = candidate(out, net, history, new, [], gain, a, good.table, name)
        verify_work(invalid.wire, history)
        assert invalid.id != good.id
        cases.append(dict(case=name, block=invalid.id, reason=reason, weight=0))
    late = Record(**vars(new))
    late.time_ms = med(history, old.height)+14400001
    invalid = candidate(out, net, history, late, [], gain, a, good.table)
    try:
        verify_work(invalid.wire, history)
    except AssertionError as error:
        assert str(error) == "block time"
    else:
        raise AssertionError("accepted an out-of-window sibling")
    cases.append(dict(case="above median drift", block=invalid.id, reason="block time", weight=0))
    bad = candidate(out, net, history, new, [], gain, a, results(a, old.model, new.model, columns, histories, True))
    verify_work(bad.wire, history)
    for c in (bad, good):
        upheld = c.table.first != good.table.first
        row = out.add("ExamResult", c.table.result, "exam-result", block=c.id, index=0, draw=a.trial["draw"],
                      before=old.model.id, after=new.model.id)
        wire = V2+c.id+c.table.first+c.table.path
        assert len(wire) == 438
        evidence = out.add("ItemDispute", wire, 70, block=c.id, result=row, root=c.table.root)
        cases.append(dict(case="item dispute", block=c.id, proof=evidence, index=0, upheld=upheld,
                          work=168777127232, reason="item-mismatch" if upheld else "item-correct",
                          verdict="invalid block" if upheld else "rejected dispute"))
    return cases


def med(history, i):
    times = sorted(block.time_ms for block in history[max(0, i-10):i+1])
    return times[len(times)//2]


def expected_work(history, *, initial=PUZZLE["InitialWork"], low=PUZZLE["WorkMin"], high=2**48):
    p = len(history)-1
    assert p >= 0 and 1 <= low <= initial <= high <= 2**63
    if p == 0:
        return initial
    work = history[p].work
    assert low <= work <= high
    interval, drift = 600000, 14400000

    def filtered(i):
        now = history[i].time_ms
        if i == 0:
            return now
        previous = history[i-1].time_ms + interval - now
        older = history[i-2].time_ms + 2 * interval - now if i > 1 else previous
        middle = sorted((0, previous, older))[1]
        return now + max(0, middle - interval // 2) + min(0, middle + interval // 2)

    def rounded(numerator, divisor):
        quotient, remainder = divmod(numerator, divisor)
        return quotient + (2 * remainder >= divisor)

    elapsed = max(-drift, min(drift, filtered(p) - filtered(p-1)))
    x = interval - elapsed
    scale, denominator = 2**56, 2**17 * 11 * interval
    factor = rounded(scale * (denominator + x), denominator - x)
    for _ in range(16):
        factor = rounded(factor**2, scale)
    adjusted = rounded(work * factor, scale)
    if adjusted == work and 2 * work * abs(x) > max(elapsed, 0):
        adjusted += 1 if x > 0 else -1
    return max(low, min(high, adjusted))


def advance(history, new, interval):
    new.time_ms = history[-1].time_ms+interval
    new.work = expected_work(history)
    new.chainwork = history[-1].chainwork+new.work


def delivery(attempt, old, new):
    if attempt is None:
        return dict(score=0, data=0, positions=0, registrations=0, destinations=0,
                    productive_bytes=0, draw_positions=0)
    positions = 940*160 + 60*2048 + sum(sum(data[2]) for k, _, _, data in attempt.jobs if 7 <= k < 17)
    return dict(score=positions*2*(old.ordinal+new.ordinal), data=12, positions=3, registrations=1,
                destinations=3, productive_bytes=12, draw_positions=positions)


def stage(net, history, end):
    out, blocks = Output(), []
    for h in range(len(history), end+1):
        p = history[-1]
        number = (h-p.reset-1)//18
        trial = dict(j=number, a=h, c=h+1, s=h+4, f=h+7, b=h+17)
        if h in (1, 19):
            current = commitments(out, net, p, number)
        regs = current.signed if h in (1, 19) else current.signed[:1] if h in (2, 20) else []
        a, gain, m, table, work, payloads = None, 0, p.model, None, 0, []
        if h == end:
            assert h == current.start + 17
            a = current
            draw_attempt(out, net, a, history)
            reveal, rid = opening(out, a)
            m = model(p.model.ordinal+1)
            scoring, columns, histories = score_panel(out, net, a, p.model, m)
            gain = scoring["comparison"]["D"]
            assert gain >= a.trial["demand"]
            a.accepted = reveal+pack("qQQ", gain, 0, gain)+m.id
            a.trial["accepted"] = out.add("Accepted", a.accepted, opening=rid, quality=gain, credit=0,
                                          gain=gain, after=m.id)
            table = results(a, p.model, m, columns, histories, False)
            work = scoring["total"]
            payloads = [a.edit.pid]
        child, money = settle(out, net, p, m, a, gain)
        advance(history, child, 600000)
        mined = candidate(out, net, history, child, regs, gain, a, table)
        verify_work(mined.wire, history)
        child.id, child.header = mined.id, mined.wire
        link = out.add("Ancestry", V6+p.id+YES+mined.wire, 56, ancestor=p.id, headers=[child.id])
        paths, absence = balances(out, child, net.keys[2].account, money["changes"])
        proofs = dict(ancestry=link, balances=paths)
        charged = len(mined.wire)+len(mined.data)+(len(a.edit.payload) if a else 0)
        row = dict(height=h, block=child.id, parent=p.id, body=mined.body, state=child.sid, model=m.id,
                   chainwork=child.chainwork, trial=trial, improvement=a.trial if a else None,
                   inputs=dict(registrations=mined.regs, transactions=[], payloads=payloads),
                   settlement=money, proofs=proofs, verification=dict(checked=1544 if a else 0, work=work,
                   mode="full" if a else "rowless", bytes=charged),
                   capacity=[0, 0, 0, 0], delivery=delivery(a, p.model, m),
                   score_denominator=[720000000000000, 0], recovering=False,
                   undo=dict(parent_state=p.sid, model=p.model.id, reset=p.reset, improvements=p.model.ordinal,
                             last_target=p.last_target, chainwork=p.chainwork, supply=p.supply,
                             epoch_supply=0, tail=0, base_rate=1),
                   status="accepted" if a else "expired-unopened" if h >= 18 else "ordinary")
        if a:
            proofs["registration"] = out.add("ListProof", SINGLE, count=1, index=0)
            row.update(scoring=scoring, model_change=patch(out, p, child), vector=publish_model(out, m, p.model))
            row["negative"] = examples(out, net, history, child, a, mined, columns, histories, gain)
            row["malformed"] = dict(body=V6+b"\x80"+bytes(5), list_proof=SINGLE[2:], ledger_proof=absence[:-1],
                                    dispute=(V2+child.id+table.first+table.path)[:-1])
        blocks.append(row)
        history.append(child)
    extra = dict(funded_exam=exam_vector(out, net)) if blocks[0]["height"] == 19 else {}
    return out.export(**extra, height=end, block=child.id, genesis=net.id, blocks=blocks, chainwork=child.chainwork,
                      improvements=m.ordinal, last_target=child.last_target, supply=child.supply)


def exam_vector(out, net):
    """Independently encode the private funding example, including both post verdicts."""
    signer = net.keys[2]
    text, notice, provenance = b"Q"*167, b"private test only", V1+NO+field("offline synthetic")
    blobs = [V1+field(x) for x in (text, notice, provenance)]
    family, notices, rights = [digest("exam-blob", x) for x in blobs]
    source = (V1+b"".join(map(field, ["synthetic", "urn:fixture", "1", "CC0-1.0", "urn:fixture"]))
              +notices+rights+family+field("verbatim"))
    tokens = [ord("Q")-33]*167
    prefix = net.pool+NO+source+b"".join(blobs)+ids(tokens)
    deposit = 1000000+1000*(65+len(prefix)+16)
    post = prefix+wide(deposit)
    salt = digest("t1/exam-salt", signer.account)
    hidden = digest("exam-seal", salt+post)

    def signed(h, nonce, action, funds, event, writes, destroyed):
        data = (V1+NET+signer.account+pack("HQBB", 0, nonce, 0, 0)+wide(1)+wide(0)
                +pack("QQ", 500000, h)+NO+YES+action+NO)
        tid = out.add("Tx", data, "tx", height=h, action=action[0])
        msg = b"NACRE"+YES+NET+field("tx")+tid
        ctx = b"nacre/v1/tx"
        pq = ML_DSA_65.sign(signer.private, msg, ctx=ctx, deterministic=True)
        assert ML_DSA_65.verify(signer.key[1:-32], msg, pq, ctx=ctx)
        sig = signer.ed.sign(msg)
        signer.ed.public_key().verify(sig, msg)
        proofs = YES+NO+pq+sig+NO
        witness = out.add("WitnessBundle", V1+proofs, "tx-witness", tx=tid)
        raw = V1+data+proofs
        ref = out.add("SignedTx", raw, 13, tx=tid, witness=witness)
        units = 2000+16*len(raw)+sum(64*(32+n) for n in writes)
        assert units <= 500000 and funds >= 500000+(deposit if not nonce else 0)
        events = NO if event is None else YES+tid+field(V1+bytes([event]))
        receipt = V1+tid+NO+NO+pack("Q", units)+wide(units)+wide(0)+events
        assert len(receipt) == (113 if nonce else 77)
        receipt_id = out.add("Receipt", receipt, 57, tx=tid)
        roots = [digest("merkle-leaf", leaf) for leaf in [tid, witness, receipt]]
        escrow = 0 if nonce else deposit
        return dict(height=h, signed=ref, tx=tid, witness=witness, receipt=receipt_id, roots=roots, units=units,
                    burned=units+destroyed, escrow=escrow, balance=funds-units-escrow)

    seal = signed(500, 0, bytes([56])+net.pool+NO+hidden+wide(deposit), 8000000, None, [2211], 0)
    opening = bytes([57])+seal["tx"]
    good = signed(503, 1, opening+salt+post, seal["balance"], 0, [18, 51], 0)
    bad = signed(504, 1, opening+ZERO+post, seal["balance"], 1, [], deposit)
    assert digest("exam-seal", ZERO+post) != hidden
    sources = YES+digest("exam-source", source)
    doc = digest("exam-document", V1+sources+family+ids(tokens))
    problem = digest("exam-problem", V2+family+sources+NO+doc)
    view = out.add("View", V1+net.pool+YES+good["tx"], "exam-view", base=net.pool, posts=[good["tx"]])
    assert all(family != key[:32] and job != tokens for bucket in net.catalog for key, job in bucket)
    overlay = [sorted(net.catalog[0]+[(family+problem, tokens)])]+net.catalog[1:]
    draw, _ = panel(out, Record(catalog=overlay), ZERO, view)
    return dict(account=signer.account, starting_balance=8000000, trial=dict(j=0, a=501, c=502, s=505, f=508, b=518),
                seal=seal, agreement=good, alternative_mismatch=bad, deposit=deposit, unlock=618, family=family,
                problem=problem, view=view, zero_seed_draw=draw)


def retarget(net, genesis):
    forks = []
    for interval, count in [(300000, 8), (1200000, 9)]:
        history = [genesis]
        for _ in range(count):
            old = history[-1]
            sink = Output()
            new, _ = settle(sink, net, old, old.model, None, 0)
            advance(history, new, interval)
            mined = candidate(sink, net, history, new, [], 0)
            verify_work(mined.wire, history)
            new.id = mined.id
            history.append(new)
        forks.append(dict(step_ms=interval, height=count, chainwork=new.chainwork, work=new.work, block=new.id))
        mining_time(net, f"retarget {interval} ms")
    assert [fork["chainwork"] for fork in forks] == [92, 37]
    return forks


def mining_time(net, name):
    print(f"{name} RandomX mining {net.mining_seconds:.3f}s", flush=True)
    net.mining_seconds = 0.0


def main():
    if not __debug__:
        raise RuntimeError("run with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--output-dir", type=Path, help="directory to verify")
    selection.add_argument("--source-revision", help="source revision to verify by its source revision")
    args = parser.parse_args()
    directory = args.output_dir or trace_dir(args.source_revision)
    net, zero, initial = genesis()
    main_chain, retry = [zero], [zero]
    first = stage(net, main_chain, 18)
    mining_time(net, "01")
    second = stage(net, main_chain, 36)
    mining_time(net, "02")
    alternate = stage(net, retry, 36)
    mining_time(net, "01-retry")
    assert len(main_chain) == len(retry) == 37
    assert next(i for i, (x, y) in enumerate(zip(main_chain, retry)) if x.id != y.id) == 18
    assert (main_chain[18].supply, main_chain[36].supply, retry[36].supply) == (
        18*BLOCK_PAY + 385802, 36*BLOCK_PAY + 1157406, 36*BLOCK_PAY + 385802)
    assert main_chain[36].chainwork == retry[36].chainwork == 288
    assert main_chain[36].last_target == 17180 and retry[36].last_target == 8590
    winner, other = sorted([main_chain, retry], key=lambda chain: chain[-1].id)
    try:
        verify_work(main_chain[19].header, retry[:19])
    except AssertionError as error:
        assert str(error) == "wrong-branch"
    else:
        raise AssertionError("accepted a stale rival header")
    alternate["fork"] = dict(first_difference=18, main=main_chain[18].id, retry=retry[18].id,
                             tie_winner=winner[-1].id, conflicting_pin=other[18].id, before_pin="rollback",
                             stale=dict(block=main_chain[19].id, selected_parent=retry[18].id, reason="wrong-branch"),
                             after_pin="finality-conflict", retarget=retarget(net, zero))
    manifest = "".join(compare(directory, name, obj) for name, obj in [
        ("00-genesis", initial), ("01", first), ("02", second), ("01-retry", alternate)])
    assert manifest.encode() == (directory/"SHA256SUMS").read_bytes()
    assert (initial["source_revision"].hex()+"\n").encode() == (directory/"SOURCE_REVISION").read_bytes()


if __name__ == "__main__":
    main()
