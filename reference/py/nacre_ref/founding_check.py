"""Independent verifier of a public founding bundle.

Recompute every founding pin and the genesis ID G from the bundle and its
separately protected inventory alone, without the Rust implementation. Only
the standard library and the reference modules for the parameter table,
zero model, scorer, reward table and Pool envelope are used; BLAKE3 falls
back to the standard-library implementation when the package is absent.

Every member is compared with the inventory by name, kind, length and
SHA-256 before it is decoded, and an extra or missing member refuses. The
catalog is traversed structurally from the Suites and Pool roots: every
object file must be authenticated and reached exactly once under its listed
kind, within the installer bounds. The printed report is line for line the
one ``nacre-founding verify`` prints.

    python3 -I -B reference/py/check_founding.py verify --bundle DIR --inventory FILE [--genesis HEX] [--revision HEX]
"""
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

try:
    import blake3 as _package  # noqa: F401
except ImportError:
    from . import blake3_fallback
    sys.modules["blake3"] = blake3_fallback

from . import parameters, rewards, scorer  # noqa: E402
from .catalog import bucket_size_ok, check_safety_pool, quotas, rows, safety_pool_policy  # noqa: E402
from .model import PINS, PRODUCTION, TINY, TOKENIZER, V, Model  # noqa: E402
from .nbe import H, NONE, Reader, V1, V2, Z, seq, u8, u16, u32, u64, u128  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
LICENSE_SOURCE = ROOT / "crates" / "nacre-text" / "TOKENIZER-LICENSE"
DEFINITION_FILES = (
    "00-conventions.md", "01-model.md", "02-manifest.md", "03-scorer.md", "04-edits.md", "05-exam.md",
    "06-consensus.md", "07-rewards.md", "08-transactions.md", "09-crypto.md", "10-upgrades.md", "11-p2p.md",
    "12-node.md", "13-interfaces.md", "14-inference-market.md", "15-incentives.md",
)
TYPED = {"reward-table.nbe": "RewardTable", "tokenizer.nbe": "Tokenizer", "scorer.nbe": "Scorer",
         "coefficients.nbe": "Coefficients", "inverse-root.nbe": "InverseRoot"}
TYPED_INPUTS = ("parameters.nbe", *TYPED)
TYPED_MAX = {"reward-table.nbe": 65536, "tokenizer.nbe": len(TOKENIZER), "scorer.nbe": len(scorer.SCORER),
             "coefficients.nbe": 218, "inverse-root.nbe": 34}
ARTIFACTS = tuple(zip(("tokenizer.json", "tokenizer_config.json", "chat_template.jinja"), PINS))
LICENSE = "TOKENIZER-LICENSE"
KINDS = {"Blob": 24, "Source": 25, "Document": 26, "Problem": 27, "Shard": 28, "Suites": 29, "Pool": 30}
KIND_NAMES = {number: name for name, number in KINDS.items()}
TAGS = {24: "exam-blob", 25: "exam-source", 26: "exam-document", 27: "exam-problem", 28: "exam-shard",
        29: "exam-suites", 30: "exam-pool"}
CATALOG_BYTES = dict(enumerate((16777222, 16384, 16777216, 1048576, 65541, 1048576, 1048576), 24))
MAX_CATALOG_OBJECTS = 262144
MAX_CATALOG_BYTES = 1024 * 1024 * 1024
MAX_DOCUMENT = 1048576
MAX_INVENTORY = 64 << 20  # 262144 object entries at about 232 bytes each, plus the other members
TABLE_BYTES = 13287
GENESIS_BYTES = 274
FOUNDING_FORMAT = 10
REPORT_START = "\n\n## Exam catalog report\n\n```json\n"
REPORT_END = "\n```\n"
HEX = frozenset("0123456789abcdef")


class Refused(ValueError):
    """The bundle, inventory or an expectation differs."""


def refuse(message):
    raise Refused(message)


def check(ok, message):
    if not ok:
        refuse(message)


def is_hash(text):
    return isinstance(text, str) and len(text) == 64 and set(text) <= HEX


def is_int(value, bits):
    return type(value) is int and 0 <= value < 1 << bits


def read_file(path, maximum):
    info = os.lstat(path)
    check(stat.S_ISREG(info.st_mode), f"{path} is not a regular file")
    check(info.st_size <= maximum, f"{path} has {info.st_size} bytes, more than {maximum}")
    with open(path, "rb") as file:
        raw = file.read(maximum + 1)
    check(len(raw) == info.st_size, f"{path} changed while it was read")
    return raw


class Listed:
    """A catalog object checked against its inventory entry when listed. Its bytes stay on disk and are
    read again, and checked again, only when the catalog walk reaches it."""

    def __init__(self, path, name, length, sha256):
        self.path, self.name, self.length, self.sha256 = path, name, length, sha256

    def read(self):
        raw = read_file(self.path, self.length)
        check(len(raw) == self.length and hashlib.sha256(raw).hexdigest() == self.sha256,
              f"{self.name} differs from its inventory length or SHA-256")
        return raw


def _unique(pairs):
    result = {}
    for key, value in pairs:
        check(key not in result, f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def read_inventory(path):
    raw = read_file(path, MAX_INVENTORY)
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        refuse(f"inventory: {error}")
    check(isinstance(document, dict) and document.keys() == {"version", "genesis", "source_revision", "files"},
          "inventory fields")
    check(is_int(document["version"], 8) and document["version"] == 1, "inventory version")
    files = document["files"]
    check(isinstance(files, list), "inventory files")
    for entry in files:
        check(isinstance(entry, dict) and entry.keys() == {"name", "kind", "length", "sha256"}, "inventory entry")
        check(isinstance(entry["name"], str) and isinstance(entry["kind"], str) and is_int(entry["length"], 64),
              "inventory entry types")
    names = [entry["name"].encode("utf-8") for entry in files]
    check(all(a < b for a, b in zip(names, names[1:])), "inventory names are not unique and in byte order")
    check(is_hash(document["genesis"]) and is_hash(document["source_revision"])
          and all(is_hash(entry["sha256"]) for entry in files), "inventory digests are not lowercase hex IDs")
    return document


def tree(root):
    """Every regular file below root by its /-separated name; links and other entries refuse."""
    check(stat.S_ISDIR(os.lstat(root).st_mode), f"{root} is not a directory")
    names, pending = [], [(Path(root), "")]
    while pending:
        directory, prefix = pending.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                name = prefix + entry.name
                mode = entry.stat(follow_symlinks=False).st_mode
                if stat.S_ISDIR(mode):
                    pending.append((Path(entry.path), name + "/"))
                elif stat.S_ISREG(mode):
                    names.append(name)
                else:
                    refuse(f"{entry.path} is neither a regular file nor a directory")
    return sorted(names, key=lambda n: n.encode("utf-8"))


def check_spec_name(name):
    """Reserve only exact definition and typed input names, regardless of suffix."""
    allowed = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")
    member = (name != "" and name[0].isascii() and name[0].isalnum() and not name.endswith(".")
              and len(name.encode("utf-8")) <= 255 and set(name) <= allowed)
    check(member and name not in DEFINITION_FILES and name not in TYPED_INPUTS,
          f"founding document name {name!r} is not a distinct single member")


def role(name):
    """(role, detail) of one canonical member name; every other name refuses."""
    directory, _, file = name.partition("/")
    if not _:
        if name == "genesis.nbe":
            return "genesis", None
        if name == "parameters.nbe":
            return "parameters", None
    elif directory == "definition":
        if file in DEFINITION_FILES:
            return "definition", DEFINITION_FILES.index(file)
        if file in TYPED:
            return "typed", file
        try:
            check_spec_name(file)
        except Refused:
            refuse(f"{name!r} is not a bundle member")
        return "spec", file
    elif directory == "objects":
        if is_hash(file):
            return "object", bytes.fromhex(file)
    elif directory == "tokenizer":
        if file == LICENSE:
            return "license", None
        names = [artifact for artifact, _ in ARTIFACTS]
        if file in names:
            return "artifact", names.index(file)
    refuse(f"{name!r} is not a bundle member")


def max_length(what, detail, kind):
    """The largest admissible length of one member under its listed kind."""
    if what == "typed":
        return TYPED_MAX[detail]
    if what == "object":
        return CATALOG_BYTES[KINDS[kind]]
    if what == "artifact":
        return ARTIFACTS[detail][1][0]
    if what == "license":
        return LICENSE_SOURCE.stat().st_size
    return {"genesis": GENESIS_BYTES, "parameters": TABLE_BYTES, "spec": MAX_DOCUMENT, "definition": MAX_DOCUMENT}[what]


ROLE_KINDS = {"genesis": "Genesis", "parameters": "ParameterTable", "spec": "UpgradeSpec",
              "definition": "FormatDefinition", "artifact": "TokenizerArtifact", "license": "License"}


def check_randomx_pin(definition):
    lines = [line[:-1] if line.endswith("\r") else line for line in definition.split("\n")]
    for field, expected in (("| RandomXRelease |", "v2.0.1 |"),
                            ("| RandomXCommit |", "aaafe71322df6602c21a5c72937ac284724ae561 |")):
        rows = [line.strip()[len(field):] for line in lines if line.strip().startswith(field)]
        check(len(rows) == 1 and rows[0].strip() == expected, "unsupported RandomX source pin")


def founding_policy(profile):
    """Pool 4 policy 3 for the production founding, policy 2 for the tiny and test profiles."""
    return 3 if profile is PRODUCTION else 2


def report_roots(spec):
    text = spec.decode("utf-8")
    at = text.rfind(REPORT_START)
    check(at >= 0 and text.endswith(REPORT_END), "founding document lacks its final exam catalog report")
    body = text[at + len(REPORT_START):-len(REPORT_END)]
    try:
        report = json.loads(body, object_pairs_hook=_unique)
    except (json.JSONDecodeError, Refused):
        refuse("founding document lacks its final exam catalog report")
    check(isinstance(report, dict) and all(key in report for key in ("version", "pool", "suites", "draw_rows"))
          and is_int(report["version"], 8) and report["version"] == 1 and is_hash(report["pool"])
          and is_hash(report["suites"]) and is_int(report["draw_rows"], 64),
          "founding document lacks its final exam catalog report")
    return bytes.fromhex(report["pool"]), bytes.fromhex(report["suites"]), report["draw_rows"]


def check_table(raw, profile):
    check(len(raw) == TABLE_BYTES, f"parameters.nbe has {len(raw)} bytes, expected {TABLE_BYTES}")
    check(raw[:4] == bytes.fromhex("0100c101"), "parameters.nbe is not a 193-row version 1 table")
    settings = parameters.decode(raw, founding=True)
    money = {key: settings[7, key][0] for key in parameters.MONEY_BOUNDS}
    tiny = profile is TINY
    # A production table commits the InitialWork measured at founding; every
    # other row is the reference. The genesis pin authenticates the value.
    work = parameters.founding_initial_work(settings, tiny)
    check(parameters.is_founding_profile(settings, tiny=tiny, money=money)
          and raw == parameters.founding_table(tiny=tiny, money=money, initial_work=work),
          "parameters.nbe differs from the founding table of its money terms and profile")
    check(settings[parameters.BLOCK_VERSION][0] == 8 and settings[parameters.OUTCOME_FLAG][0] == 0,
          "founding table selectors")
    return settings


class Catalog:
    """Structural traversal of the reachable catalog with authenticated copies."""

    def __init__(self, objects, pool, suites, policy):
        self.objects, self.pool, self.suites = objects, pool, suites
        self.quotas = quotas(policy)
        self.selectors = bytes((0, policy, 0))
        self.shards, self.problems = {}, {}
        self.total = 0
        self.reached = {}
        self.reached_bytes = 0

    def walk(self):
        frontier = [(29, self.suites), (30, self.pool)]
        while frontier:
            key = frontier.pop()
            if key in self.reached:
                continue
            kind, digest = key
            listed = self.objects.get(digest)
            check(listed is not None, f"catalog: missing {KIND_NAMES[kind]} objects/{digest.hex()}")
            check(listed[0] == kind, f"objects/{digest.hex()} is listed as {KIND_NAMES[listed[0]]} "
                                     f"but reached as {KIND_NAMES[kind]}")
            raw = listed[1].read()
            check(len(raw) <= CATALOG_BYTES[kind] and H(TAGS[kind], raw) == digest,
                  f"catalog: wrong copy of objects/{digest.hex()}")
            self.admit(key, len(raw))
            frontier.extend(self.visit(kind, digest, raw))
        return self.reached

    def admit(self, key, length):
        """Count one reached object against the installer bound: 262144 objects and 1 GiB."""
        self.reached[key] = length
        self.reached_bytes += length
        check(len(self.reached) <= MAX_CATALOG_OBJECTS and self.reached_bytes <= MAX_CATALOG_BYTES,
              "catalog: installer catalog bounds")

    def visit(self, kind, digest, raw):
        r = Reader(raw, CATALOG_BYTES[kind])
        r.version(b"\x04\x00" if kind == 30 else V2 if kind >= 27 else V1)
        if kind in (29, 30):
            edges = self.roster(kind, r)
        elif kind == 28:
            edges = self.shard(digest, r)
        elif kind == 27:
            edges = self.problem(digest, r)
        elif kind == 26:
            sources = r.items(lambda: r.take(32), 4096, 32, True)
            rendered = r.take(32)
            ids = r.items(lambda: r.uint(4), 1 << 21, 4)
            check(all(token < V for token in ids), "catalog: document token ID")
            edges = [(24, rendered), *((25, source) for source in sources)]
        elif kind == 25:
            fields = [r.string(cap) for cap in (128, 2048, 256, 64, 2048)]
            blobs = [r.take(32) for _ in range(3)]
            transform = r.string(4096)
            check(all(fields) and transform, "catalog: empty source field")
            edges = [(24, blob) for blob in blobs]
        else:
            check(r.blob(1 << 24) != b"", "catalog: empty blob")
            edges = []
        r.finish()
        return edges

    def roster(self, kind, r):
        kinds = range(7) if kind == 30 else range(7, 25)
        if kind == 30:
            check(r.take(3) == self.selectors, "catalog: pool selectors")
        check(r.count(18) == len(kinds), "catalog: bucket roster")
        edges = []
        for k in kinds:
            check(r.uint(1) == k, "catalog: bucket kind")
            size = r.uint(4)
            self.total += size
            check(bucket_size_ok(self.quotas[k], size) and self.total <= 1 << 22, "catalog: bucket size")
            check(r.count(1024, 32) == (size + 1023) // 1024, "catalog: shard count")
            for offset in range(0, size, 1024):
                shard = r.take(32)
                check(shard not in self.shards, "catalog: repeated shard")
                self.shards[shard] = k, min(size - offset, 1024)
                edges.append((28, shard))
        if kind == 30:
            check(r.take(32) == self.suites, "catalog: pool suites")
            check(r.uint(2) == 1 and r.uint(1) == 8, "catalog: safety generator and quota")
            edges.append((29, self.suites))
        return edges

    def shard(self, digest, r):
        k, count = self.shards[digest]
        check(r.uint(1) == k and r.count(1024, 64) == count, "catalog: shard commitment")
        edges, previous = [], None
        for _ in range(count):
            family, problem = r.take(32), r.take(32)
            check(previous is None or previous < family, "catalog: family order")
            check(problem not in self.problems, "catalog: repeated problem")
            self.problems[problem] = k, family
            edges.append((27, problem))
            previous = family
        return edges

    def problem(self, digest, r):
        k, family = self.problems[digest]
        check(r.take(32) == family, "catalog: problem family")
        sources = r.items(lambda: r.take(32), 4096, 32, True)
        check(sources and r.uint(1) == k, "catalog: problem kind and sources")
        edges = [(25, source) for source in sources]
        if k < 7:
            edges.append((26, r.take(32)))
        else:
            r.take(r.end - r.pos)
        return edges


def verify(bundle, inventory_path, *, genesis=None, revision=None):
    """Verify one bundle; return the canonical report text or raise Refused/ValueError/OSError."""
    bundle = Path(bundle)
    inventory = read_inventory(inventory_path)
    files = inventory["files"]
    names = tree(bundle)
    listed = {entry["name"] for entry in files}
    for name in names:
        check(name in listed, f"extra bundle member {name}")
    present = set(names)
    for entry in files:
        check(entry["name"] in present, f"missing bundle member {entry['name']}")

    contents = {"definitions": [None] * 16, "typed": {}, "objects": {}, "artifacts": [None] * 3}
    total = 0
    for entry in files:
        name, kind = entry["name"], entry["kind"]
        what, detail = role(name)
        if what == "object":
            check(kind in KINDS, f"{name} is listed with kind {kind}")
        else:
            check(kind == (TYPED[detail] if what == "typed" else ROLE_KINDS[what]), f"{name} is listed with kind {kind}")
        check(entry["length"] <= max_length(what, detail, kind),
              f"{name} is listed with {entry['length']} bytes, more than its kind admits")
        path = bundle.joinpath(*name.split("/"))
        raw = read_file(path, entry["length"])
        check(len(raw) == entry["length"] and hashlib.sha256(raw).hexdigest() == entry["sha256"],
              f"{name} differs from its inventory length or SHA-256")
        total += len(raw)
        if what == "spec":
            check("spec" not in contents, "the bundle has more than one founding document")
            contents["spec"] = detail, raw
        elif what == "definition":
            contents["definitions"][detail] = raw
        elif what == "typed":
            contents["typed"][detail] = raw
        elif what == "object":
            contents["objects"][detail] = KINDS[kind], Listed(path, name, entry["length"], entry["sha256"])
        elif what == "artifact":
            contents["artifacts"][detail] = raw
        else:
            contents[what] = raw

    def member(key, label):
        check(contents.get(key) is not None, f"missing bundle member {label}")
        return contents[key]

    genesis_raw = member("genesis", "genesis.nbe")
    _, spec = member("spec", "definition/<founding document>")
    definitions = []
    for raw, name in zip(contents["definitions"], DEFINITION_FILES):
        check(raw is not None, f"missing bundle member definition/{name}")
        definitions.append(raw)
    typed = {}
    for name in TYPED:
        check(name in contents["typed"], f"missing bundle member definition/{name}")
        typed[name] = contents["typed"][name]
    table = member("parameters", "parameters.nbe")

    # Genesis envelope, network, time and profile.
    check(len(genesis_raw) == GENESIS_BYTES, "genesis.nbe is not a 274-byte Genesis")
    r = Reader(genesis_raw)
    r.version(V1)
    network, fork, time_ms = r.uint(4), r.uint(4), r.uint(8)
    stored = [r.take(32) for _ in range(8)]
    r.finish()
    check(network != 0, "genesis network ID")
    check(fork == 0, "genesis fork ID")
    zero_model, _, _, _, _, pool_id, suites_id, _ = stored
    profile = next((p for p in (PRODUCTION, TINY) if Model(p).id == zero_model), None)
    check(profile is not None, "genesis zero model is neither profile's")
    check(time_ms != 0, "genesis time_ms must be nonzero")
    check(network != 1 or profile is PRODUCTION, "mainnet genesis model profile")

    # Sources: lengths, UTF-8, RandomX pin and the source revision.
    digest = hashlib.sha256()
    for raw in (spec, *definitions):
        check(0 < len(raw) <= MAX_DOCUMENT, "founding source bytes")
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            refuse("founding source is not UTF-8")
        digest.update(u64(len(raw)) + raw)
    check_randomx_pin(definitions[6].decode("utf-8"))
    source_revision = digest.digest()
    check(inventory["source_revision"] == source_revision.hex()
          and (revision is None or revision == source_revision), "founding source revision SHA-256 differs")

    # Pool 4, Suites and the embedded catalog report.
    objects = contents["objects"]
    for digest_id, kind in ((pool_id, 30), (suites_id, 29)):
        check(objects.get(digest_id, (None,))[0] == kind,
              f"missing bundle member {KIND_NAMES[kind]} objects/{digest_id.hex()}")
    pool, suites = objects[pool_id][1].read(), objects[suites_id][1].read()
    check_safety_pool(pool, suites_id)
    policy = safety_pool_policy(pool)
    check(policy == founding_policy(profile), "founding Pool policy of the profile")
    check(H("exam-pool", pool) == pool_id and H("exam-suites", suites) == suites_id
          and suites[:2] == V2, "founding Pool or Suites copy")
    # Draw rows come from the Pool policy: 1552 under policy 2, 1008 under the text policy 3.
    check(report_roots(spec) == (pool_id, suites_id, rows(policy)),
          "the founding catalog report differs from the Pool and Suites inputs")

    # Parameter table and the pinned typed inputs of the profile.
    settings = check_table(table, profile)
    scoring = scorer.scorer_definition(profile)
    inverse = scorer.INVERSE2 if profile is PRODUCTION else scorer.INVERSE
    check(typed["tokenizer.nbe"] == TOKENIZER, "tokenizer.nbe differs from the pinned tokenizer")
    check(typed["scorer.nbe"] == scoring, "scorer.nbe differs from the profile scorer")
    check(typed["coefficients.nbe"] == scorer.COEFFICIENTS and typed["inverse-root.nbe"] == inverse,
          "scorer tables differ")
    check(typed["reward-table.nbe"] == rewards.table(), "reward-table.nbe differs from the reward table")

    # The founding derivation.
    format_rows = [(i, H("format-definition", raw)) for i, raw in enumerate(definitions)]
    formats = V1 + seq(u8(i) + u16(FOUNDING_FORMAT) + d for i, d in format_rows) + NONE + NONE
    ids = dict(UpgradeSpec=H("upgrade-spec", spec), Formats=H("formats", formats),
               ParameterTable=H("parameters", table), RewardTable=H("reward-table", typed["reward-table.nbe"]),
               Tokenizer=H("tokenizer", typed["tokenizer.nbe"]), Scorer=H("scorer", scoring),
               Coefficients=H("coefficients", typed["coefficients.nbe"]),
               InverseRoot=H("inverse-root", typed["inverse-root.nbe"]), Pool=pool_id, Suites=suites_id)
    rules = V1 + Z + b"".join(ids[key] for key in ("UpgradeSpec", "Formats", "ParameterTable", "Tokenizer",
                                                   "Scorer", "Pool", "Suites", "RewardTable")) + NONE
    ids["RuleSet"] = H("rules", rules)
    upgrade = V1 + ids["RuleSet"] + seq(())
    ids["UpgradeState"] = H("upgrade-state", upgrade)
    zero = Model(profile)
    manifest = zero.manifest
    ids["Manifest"] = H("manifest", manifest)
    check(ids["Manifest"] == zero.id == zero_model, "zero manifest")
    base_rate = settings[7, "BaseInitial"][0]
    state = V2 + Z + u128(zero.size) + u128(0) + u128(0) + u8(0) + u128(base_rate) + ids["UpgradeState"]
    check(len(state) == 131, "state length")
    ids["State"] = H("state", state)
    derived = (V1 + u32(network) + u32(0) + u64(time_ms) + zero.id + ids["State"] + ids["RuleSet"]
               + ids["ParameterTable"] + ids["RewardTable"] + pool_id + suites_id + ids["Tokenizer"])
    check(derived == genesis_raw, "genesis.nbe differs from the founding derivation")
    ids["Genesis"] = g = H("genesis", derived)

    # Tokenizer artifacts and license.
    for raw, (name, (length, sha)) in zip(contents["artifacts"], ARTIFACTS):
        check(raw is not None, f"missing bundle member tokenizer/{name}")
        check(len(raw) == length and hashlib.sha256(raw).hexdigest() == sha,
              f"tokenizer/{name} differs from its pinned artifact")
    license_raw = member("license", f"tokenizer/{LICENSE}")
    check(license_raw == LICENSE_SOURCE.read_bytes(), "the tokenizer license differs")

    # Every object reached exactly once under its listed kind.
    reached = Catalog(objects, pool_id, suites_id, policy).walk()
    for digest_id, (kind, _) in objects.items():
        check((kind, digest_id) in reached, f"objects/{digest_id.hex()} is not reached from the Pool and Suites roots")

    check(inventory["genesis"] == g.hex(), "the inventory genesis ID differs from the derivation")
    check(genesis is None or genesis == g, "the derived genesis ID differs from the expected G")

    lines = ["nacre-founding-verification 1", f"source-revision {source_revision.hex()}", f"network {network}",
             "fork 0", f"time-ms {time_ms}", f"profile {'nacre' if profile is PRODUCTION else 'nacre-tiny'}",
             f"bundle-files {len(files)}", f"bundle-bytes {total}", f"catalog-objects {len(reached)}",
             f"catalog-bytes {sum(reached.values())}", f"id UpgradeSpec {ids['UpgradeSpec'].hex()}"]
    lines += [f"id FormatDefinition {i:02} {FOUNDING_FORMAT} {d.hex()}" for i, d in format_rows]
    lines += [f"id {key} {ids[key].hex()}" for key in (
        "Formats", "ParameterTable", "RewardTable", "Tokenizer", "Scorer", "Coefficients", "InverseRoot", "Pool",
        "Suites", "RuleSet", "UpgradeState", "Manifest", "State", "Genesis")]
    lines += [f"rules predecessor {Z.hex()}", "rules bridge none", f"state ledger {Z.hex()}", "state balances 0",
              f"state minimum {zero.size}", "state supply 0", "state epoch-supply 0", "state tail 0",
              f"state base-rate {base_rate}", f"upgrade active {ids['RuleSet'].hex()}", "upgrade proposals 0"]
    for kind, preimage in (("Formats", formats), ("Manifest", manifest), ("State", state),
                           ("UpgradeState", upgrade), ("RuleSet", rules), ("Genesis", derived)):
        lines.append(f"preimage {kind} {preimage.hex()}")
    lines.append(f"G {g.hex()}")
    return "".join(line + "\n" for line in lines)


USAGE = ("usage: check_founding.py verify --bundle DIR --inventory FILE "
         "[--genesis HEX] [--revision HEX]\n")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] != "verify":
        sys.stderr.write(USAGE)
        return 2
    options, rest = {}, iter(argv[1:])
    for name in rest:
        value = next(rest, None)
        if name not in ("--bundle", "--inventory", "--genesis", "--revision") or value is None or name in options:
            sys.stderr.write(USAGE)
            return 2
        options[name] = value
    if "--bundle" not in options or "--inventory" not in options:
        sys.stderr.write(USAGE)
        return 2
    expected = {}
    for name, key in (("--genesis", "genesis"), ("--revision", "revision")):
        if name in options:
            if not is_hash(options[name]):
                sys.stderr.write(f"check_founding: refused: {name} is not 64 lowercase hex digits\n")
                return 1
            expected[key] = bytes.fromhex(options[name])
    try:
        text = verify(options["--bundle"], options["--inventory"], **expected)
    except (ValueError, OSError, KeyError) as error:
        sys.stderr.write(f"check_founding: refused: {error}\n")
        return 1
    sys.stdout.buffer.write(text.encode("ascii"))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
