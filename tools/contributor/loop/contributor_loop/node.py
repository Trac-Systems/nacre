"""The local node through the `nacre --json` CLI.

Only the existing CLI operations are used, the same ones the training probe
runs: chain head and trials, node sync, jobs status, model info, work
check-local, commit-prepare, commit, reveal, release-status and results.
"""

import base64
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import struct
import time
from contextlib import contextmanager
from contextvars import ContextVar

from . import evidence, store

# The default trial layout (spec 06, Trials) for a schedule the node cannot
# list yet: seal a+1, draw a+4, first a+7, last a+17.
DEFAULT_OFFSETS = {"seal": 1, "draw_height": 4, "first": 7, "last": 17}
MAX_PAGES = 64
# A typed error code (spec 13 Code): lowercase words joined by hyphens.
CODE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
HASH = re.compile(r"[0-9a-f]{64}")
_deadline = ContextVar("command_deadline", default=None)


class NodeError(RuntimeError):
    def __init__(self, code, message, reply=None, *, operation=None):
        super().__init__("%s: %s" % (code, message))
        self.code = code
        self.reply = reply
        self.operation = operation


@contextmanager
def command_budget(seconds):
    """Share one deadline across a sequence of CLI calls in the calling thread."""
    token = _deadline.set(time.monotonic() + seconds)
    try:
        yield
    finally:
        _deadline.reset(token)


def command_time_left():
    deadline = _deadline.get()
    if deadline is None:
        return math.inf
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise NodeError("timeout", "the command deadline expired")
    return remaining


STANDING_OPERATIONS = frozenset({
    "node/principal", "node/sync", "chain/head", "chain/trials", "exam/inventory", "model/info",
    "model/export", "jobs/status", "jobs/read", "compute/budget", "work/edit-activity", "work/edit-capacity",
    "work/build", "work/check-local", "work/commit-prepare", "work/commit", "work/reveal", "work/release-status",
    "work/results",
})


def permission_reason(operations):
    missing = STANDING_OPERATIONS.intersection(operations)
    if missing:
        return ("The training service's node permission is missing: %s. Add %s to this service's grant."
                % (", ".join(sorted(missing)), "it" if len(missing) == 1 else "them"))


class Node:
    def __init__(self, binary, data, env=None, timeout=600, runner=subprocess.run):
        self.binary = binary
        self.data = data
        self.env = env
        self.timeout = timeout
        self.runner = runner

    def call(self, *args, timeout=None):
        command = [self.binary, "--json", "--data", self.data, *[str(a) for a in args]]
        try:
            done = self.runner(command, capture_output=True, env=self.env,
                               timeout=min(timeout or self.timeout, command_time_left()), stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise NodeError("timeout", "nacre %s did not answer in time" % " ".join(map(str, args[:2])))
        except OSError as error:
            raise NodeError("unavailable", "nacre could not be started (%s)" % type(error).__name__) from None
        text = done.stdout.decode(errors="replace").strip()
        try:
            reply = json.loads(text.splitlines()[-1] if text else "")
        except (ValueError, IndexError):
            raise NodeError("no-reply", "nacre %s exited %d without a JSON reply" % (
                " ".join(map(str, args[:2])), done.returncode))
        if not isinstance(reply, dict):
            raise NodeError("bad-reply", "nacre returned a malformed envelope")
        if reply.get("ok") is not True:
            error = reply.get("error") or {}
            if not isinstance(error, dict):
                raise NodeError("bad-reply", "nacre returned a malformed error")
            code = error.get("code", "error")
            if not isinstance(code, str) or len(code) > 64 or not CODE.fullmatch(code):
                # An invalid code leaves the effect's outcome open, like a lost reply.
                raise NodeError("bad-reply", "nacre returned an invalid error code", reply)
            message = error.get("message", "")
            raise NodeError(code, message if isinstance(message, str) else "", reply,
                            operation="/".join(map(str, args[:2])))
        return reply.get("data")

    @staticmethod
    def ref(kind, ident, size):
        return json.dumps({"type": kind, "id": ident, "bytes": str(size)}, separators=(",", ":"))

    def head(self):
        return self.call("chain", "head")

    def sync(self):
        return self.call("node", "sync")

    def model(self, source="head"):
        return self.call("model", "info", "--source", source)

    def pages(self, *args, fields=(), max_pages=MAX_PAGES):
        """Every item of a paged read, following next_cursor to null.

        The query stays fixed. A malformed page or item, a repeated cursor
        or more than MAX_PAGES pages is an explicit failure, never a
        shorter list."""
        items, cursor, seen = [], None, set()
        for _ in range(max_pages):
            page = self.call(*args, *(("--cursor", cursor) if cursor else ()))
            if not isinstance(page, dict) or not isinstance(page.get("items"), list):
                raise NodeError("bad-reply", "nacre %s returned a malformed page" % " ".join(args[:2]))
            for item in page["items"]:
                if not isinstance(item, dict) or any(key not in item for key in fields):
                    raise NodeError("bad-reply", "nacre %s returned a malformed item" % " ".join(args[:2]))
            items.extend(page["items"])
            cursor = page.get("next_cursor")
            if cursor is None:
                return items
            if not isinstance(cursor, str) or not cursor or cursor in seen:
                raise NodeError("stale-cursor", "nacre %s repeated or broke its cursor" % " ".join(args[:2]))
            seen.add(cursor)
        raise NodeError("limit-exceeded", "nacre %s has more than %d pages" % (" ".join(args[:2]), max_pages))

    def trials(self):
        return self.pages("chain", "trials", "--source", "head",
                          fields=("anchor", "start", "trial", "seal", "draw_height", "first", "last"))

    def edit_activity(self, after):
        """Every item of `work edit-activity --source head --after AFTER`."""
        return self.pages("work", "edit-activity", "--source", "head", "--after", str(after))

    def exam_inventory(self, at, *, limit=100):
        """Stream verified metadata through the complete point-bound read."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid inventory page size")
        at = dict(at, height=str(number(at["height"])))
        args = ("exam", "inventory", "--at", json.dumps(at, separators=(",", ":")), "--limit", limit)
        binding, previous, cursor, index = None, "", None, 0
        digest = hashlib.sha256()
        while True:
            page = self.call(*args, *(("--cursor", cursor) if cursor is not None else ()))
            if (not isinstance(page, dict) or set(page) != {"items", "next_cursor"}
                    or not isinstance(page["items"], list) or not 1 <= len(page["items"]) <= limit):
                raise ValueError("malformed or empty exam inventory page")
            next_cursor = page["next_cursor"]
            if next_cursor is not None and (not isinstance(next_cursor, str) or not next_cursor
                                            or next_cursor == cursor or len(page["items"]) != limit):
                raise ValueError("invalid exam inventory continuation")
            for row in page["items"]:
                if not isinstance(row, dict) or set(row) != {
                        "binding", "index", "document", "kind", "sha256", "token_count", "loss_kinds", "base"}:
                    raise ValueError("malformed exam inventory item")
                if binding is None:
                    binding = row["binding"]
                    if (not isinstance(binding, dict) or set(binding) != {
                            "at", "rules", "pool", "suites", "policy", "tokenizer", "release", "manifest",
                            "total", "digest"} or not same_point(binding["at"], at)
                            or any(not isinstance(binding[k], str) or not HASH.fullmatch(binding[k])
                                   for k in ("rules", "pool", "suites", "tokenizer", "release", "manifest", "digest"))
                            or type(binding["policy"]) is not int or binding["policy"] not in range(4)):
                        raise ValueError("invalid exam inventory binding")
                    total = number(binding["total"])
                    if not 0 < total < 2 ** 64:
                        raise ValueError("invalid exam inventory total")
                    digest.update(struct.pack("<H", 1))
                    for key in ("rules", "pool", "tokenizer"):
                        digest.update(bytes.fromhex(binding[key]))
                    digest.update(struct.pack("<Q", total))
                ref, kinds = row["document"], row["loss_kinds"]
                if (row["binding"] != binding or number(row["index"]) != index or index >= total
                        or not isinstance(ref, dict) or set(ref) != {"type", "id", "bytes"}
                        or ref["type"] != "Document" or row["kind"] != 26
                        or not isinstance(ref["id"], str) or not HASH.fullmatch(ref["id"]) or ref["id"] <= previous
                        or not isinstance(row["sha256"], str) or not HASH.fullmatch(row["sha256"])
                        or type(row["token_count"]) is not int or not 0 < row["token_count"] <= 1 << 21
                        or type(row["base"]) is not bool or not isinstance(kinds, list) or not 1 <= len(kinds) <= 7
                        or any(type(kind) is not int or kind not in range(7) for kind in kinds)
                        or kinds != sorted(set(kinds))):
                    raise ValueError("invalid or out-of-order exam inventory item")
                size = number(ref["bytes"])
                if not 0 < size <= 1 << 24:
                    raise ValueError("invalid exam Document extent")
                digest.update(bytes.fromhex(ref["id"]))
                digest.update(struct.pack("<QB", size, 26))
                digest.update(bytes.fromhex(row["sha256"]))
                digest.update(struct.pack("<IB", row["token_count"], len(kinds)))
                digest.update(bytes(kinds) + bytes([row["base"]]))
                previous = ref["id"]
                index += 1
                yield row
            if (next_cursor is None) != (index == total):
                raise ValueError("the exam inventory ended at the wrong count")
            if next_cursor is None:
                if digest.hexdigest() != binding["digest"]:
                    raise ValueError("the exam inventory digest differs from its rows")
                return
            cursor = next_cursor

    def exam_document(self, reference):
        """Read one bounded Document, including its exact end, by scoped reference."""
        size = number(reference["bytes"])
        if not 0 < size <= 1 << 24:
            raise ValueError("invalid exam Document extent")
        raw = bytearray()
        while len(raw) <= size:
            count = min(65536, size + 1 - len(raw))
            value = self.call("jobs", "read", "--id", reference["id"], "--offset", len(raw), "--length", count)
            if not isinstance(value, str) or len(value) > (count * 4 + 2) // 3:
                raise ValueError("invalid exam Document part")
            part = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
            if len(part) != min(count, size - len(raw)):
                raise ValueError("exam Document differs from its declared extent")
            raw.extend(part)
            if len(part) < count:
                return bytes(raw)

    def edit_capacity(self, point, grant, room, model=None):
        """Read one capacity document and bind it to the checked activity and release."""
        point = canonical_point(point)
        try:
            rows = self.edit_activity(number(point["height"]))
        except NodeError as error:
            if error.code == "permission-denied":
                raise
            if error.code == "stale-cursor" or not same_point(self.head(), point):
                raise NodeError("wrong-branch", "the checked point changed during edit activity") from None
            raise
        header = rows[0].get("header") if rows else None
        if not isinstance(header, dict) or not same_point(header.get("at"), point):
            if not same_point(self.head(), point):
                raise NodeError("wrong-branch", "the checked point changed during edit activity")
            raise NodeError("unverified", "edit activity has no matching checked header")
        rules = header.get("rules")
        if not isinstance(rules, str) or not HASH.fullmatch(rules):
            raise NodeError("unverified", "edit activity has no checked rules")
        if header.get("next") is None:
            raise NodeError("not-found", "the checked point has no next trial")
        release = checked_release(model if model is not None else self.model(), point)
        if header.get("model") != release[100:]:
            raise NodeError("unverified", "model info differs from the checked activity manifest")
        document = self.call("work", "edit-capacity", "--at", encode(point),
                             "--work", grant["work"], "--filing", grant["filing"], "--room", encode(room))
        if not same_point(self.head(), point):
            raise NodeError("wrong-branch", "the checked point changed during the capacity read")
        try:
            prices = document["prices"]
            valid = (complete_capacity(document)
                     and document["point"] == point
                     and document["release"] == release and document["rules"] == rules
                     and number(prices["start"]) == number(header["next"]["start"]) == number(point["height"]) + 1
                     and number(prices["trial"]) == number(header["next"]["trial"]))
        except (KeyError, TypeError, ValueError):
            valid = False
        if not valid:
            raise NodeError("unverified", "edit capacity differs from the checked point, rules, release or trial")
        return document

    def job(self, job_id):
        return self.call("jobs", "status", "--job-id", job_id)

    def admitted_jobs(self):
        """Every job the node admitted (`jobs list`)."""
        return self.pages("jobs", "list", fields=("job_id", "state", "at"))

    def artifact(self, status, *, kind="Verdict", max_bytes=1 << 20):
        """The checked body of a complete job's typed result.

        The result reference names the Artifact descriptor by its typed
        digest and length. The descriptor must name KIND at the job's point
        with a consistent extent, and the body must match its typed digest
        and length exactly before it is decoded."""
        def read(ref, size):
            # One byte past the extent shows the end of the artifact.
            result = bytearray()
            while len(result) <= size:
                length = min(65536, size + 1 - len(result))
                value = self.call("jobs", "read", "--id", ref, "--offset", len(result), "--length", length)
                if not isinstance(value, str):
                    raise ValueError("invalid job artifact encoding")
                raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
                if len(raw) > length:
                    raise ValueError("job artifact exceeds its declared extent")
                result.extend(raw)
                if len(raw) < length:
                    break
            if len(result) != size:
                raise ValueError("job artifact does not match its declared extent")
            return bytes(result)

        result = status.get("result") if isinstance(status, dict) else None
        if (not isinstance(result, dict) or result.get("type") not in (None, "Artifact")
                or not isinstance(result.get("id"), str) or not HASH.fullmatch(result["id"])):
            raise ValueError("invalid job result reference")
        size = number(result.get("bytes"))
        if not 0 < size <= 4096:
            raise ValueError("invalid job result extent")
        raw = read(result["id"], size)
        if api_digest("Artifact", raw) != result["id"]:
            raise ValueError("the job result descriptor does not match its reference")
        descriptor = json.loads(raw)
        if not isinstance(descriptor, dict) or set(descriptor) != {"kind", "at", "parts", "bytes", "digest"}:
            raise ValueError("malformed job result descriptor")
        body_bytes, parts = number(descriptor["bytes"]), number(descriptor["parts"])
        if (descriptor["kind"] != kind or not same_point(descriptor["at"], status.get("at"))
                or not 0 < body_bytes <= max_bytes or not 1 <= parts <= body_bytes
                or not isinstance(descriptor["digest"], str) or not HASH.fullmatch(descriptor["digest"])):
            raise ValueError("the job result descriptor names another kind, point or extent")
        body = read(descriptor["digest"], body_bytes)
        if api_digest(kind, body) != descriptor["digest"]:
            raise ValueError("the job result body does not match its typed digest")
        value = json.loads(body)
        if not isinstance(value, dict):
            raise ValueError("malformed job result body")
        return value

    def check_local(self, payload_ref):
        return self.call("work", "check-local", "--source", "head", "--payload", payload_ref)

    def commit_prepare(self, payload_ref, sign=False, recover=False):
        """With sign the node's installed automation session signs the core.
        With recover the node only looks up the saved signing intent of this
        payload, never signs, and adds its filing state."""
        args = ["work", "commit-prepare", "--payload", payload_ref]
        if recover:
            args.append("--recover")
        elif sign:
            args.append("--sign")
        return self.call(*args)

    def commit(self, commit_ref, budget, prepared, authority):
        return self.call("work", "commit", "--commit", commit_ref, "--budget", budget,
                         "--prepared", prepared, "--authority", authority)

    def reveal(self, opening_ref, payload_ref, budget):
        return self.call("work", "reveal", "--opening", opening_ref, "--payload", payload_ref,
                         "--budget", budget)

    def reveal_commit(self, commit, budget):
        """The node builds the opening of COMMIT from its own archive and signs it."""
        return self.call("work", "reveal", "--commit", commit, "--budget", budget)

    def release_status(self, commit):
        return self.call("work", "release-status", commit, "--source", "head")

    def results(self, commit):
        """The scoped metrics of one signed ID (`work results --commit ID`)."""
        return self.pages("work", "results", "--commit", commit, fields=("at", "name", "value", "unit"))


def api_digest(kind, raw):
    """The typed digest of a local API object of KIND (00 api-object)."""
    name = kind.encode()
    return evidence.digest(bytes([len(name)]) + name + bytes(raw), "nacre/v1/api-object")


def number(value):
    """A CLI number: N fields are decimal strings, U fields integers."""
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and re.fullmatch(r"(?:0|[1-9][0-9]*)", value):
        return int(value)
    raise ValueError("not a number")


def same_point(one, two):
    try:
        return (all(number(one[key]) == number(two[key]) for key in ("network", "fork", "height"))
                and isinstance(one["block_id"], str) and bool(re.fullmatch(r"[0-9a-f]{64}", one["block_id"]))
                and one["block_id"] == two["block_id"])
    except (ValueError, KeyError, TypeError):
        return False


def encode(value):
    return json.dumps(value, separators=(",", ":"))


def canonical_point(point):
    return {"network": number(point["network"]), "fork": number(point["fork"]),
            "height": str(number(point["height"])), "block_id": point["block_id"]}


def checked_release(encoded, point):
    try:
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        bound = {"network": int.from_bytes(raw[2:6], "little"), "fork": int.from_bytes(raw[6:10], "little"),
                 "height": int.from_bytes(raw[42:50], "little"), "block_id": raw[10:42].hex()}
        if (len(raw) == 82 and raw[:2] == b"\x01\x00" and same_point(bound, point)
                and base64.urlsafe_b64encode(raw).rstrip(b"=").decode() == encoded):
            return raw.hex()
    except (TypeError, ValueError):
        pass
    raise NodeError("unverified", "model info does not bind the checked capacity point")


# A saved capacity document is one small JSON object.
CAPACITY_BYTES = 64 << 10
CAPACITY_FIELDS = {"version", "phase", "point", "rules", "release", "scales", "limits", "prices", "one_unit_limits"}


def complete_capacity(document):
    """The closed shape of a version 1 capacity document: four scale pairs,
    the 21 EditLimits and the 50 EditPrices."""
    try:
        return (isinstance(document, dict) and set(document) == CAPACITY_FIELDS
                and type(document["version"]) is int and document["version"] == 1 and document["phase"] == "next"
                and isinstance(document["scales"], dict) and len(document["scales"]) == 4
                and isinstance(document["limits"], dict) and len(document["limits"]) == 21
                and isinstance(document["prices"], dict) and len(document["prices"]) == 50)
    except (KeyError, TypeError):
        return False


def capacity_digest(document):
    return evidence.sha(json.dumps(document, sort_keys=True).encode())


def capacity_file(loop, attempt, point, model=None):
    """Sample service headroom and save a capacity file for one attempt and grant.

    The attempt's own point is saved as capacity.json, a later point beside
    it under its block ID."""
    grant = loop.training_grant()
    if grant is None:
        raise NodeError("permission-denied", "the checked training grant is unavailable")
    config = loop.config
    free = min(shutil.disk_usage(path).free for path in (attempt["dir"], config["train"], config["data"]))
    storage_cap = config["limits"].get("storage_bytes")
    if storage_cap is not None:
        free = min(free, max(0, storage_cap - loop.training_storage_used()))
    reserve = config["evaluate_reserve_seconds"]
    room = {"memory_bytes": str(math.floor(loop.memory_cap() * 10**9)), "storage_bytes": str(free),
            "device_millis": str(math.floor((config["caps"]["seconds"] + reserve) * 1000)),
            "evaluation_millis": str(math.ceil(reserve * 1000))}
    document = loop.node.edit_capacity(point, grant, room, model)
    if not complete_capacity(document) or not same_point(document["point"], point):
        raise NodeError("unverified", "the capacity document is incomplete or names another point")
    identity = {key: grant[key] for key in ("principal", "work", "filing")}
    origin = same_point(point, attempt["point"])
    name = "capacity.json" if origin else "capacity-" + point["block_id"] + ".json"
    path = os.path.join(attempt["dir"], name)
    store.write_json(path, document)
    return path, identity, document


def capacity_inspect_args(loop, attempt, model):
    path, grant, document = capacity_file(loop, attempt, attempt["point"], model)
    attempt["capacity_grant"] = grant
    attempt["capacity_digest"] = capacity_digest(document)
    return ["--rules", document["rules"], "--limits", path]


def saved_capacity(attempt, point):
    """The attempt's saved capacity document for POINT as (path, grant, document), or None.

    The origin read is the one read of the attempt; a later point keeps
    the one fresh read taken there. Either must be unchanged since its read."""
    if same_point(point, attempt["point"]):
        if "capacity_digest" not in attempt:
            return None
        record = {"name": "capacity.json", "digest": attempt["capacity_digest"], "grant": attempt["capacity_grant"]}
    else:
        record = attempt.get("point_capacity")
        if not isinstance(record, dict) or not same_point(record.get("point"), point):
            return None
    document = store.decode_json(store.private_read(attempt["dir"], (record["name"],), CAPACITY_BYTES))
    if capacity_digest(document) != record["digest"] or not same_point(document.get("point"), point):
        raise NodeError("unverified", "the saved capacity document changed after its read")
    return os.path.join(attempt["dir"], record["name"]), record["grant"], document


def attempt_capacity(attempt):
    """The capacity document of the attempt's own checked point."""
    saved = saved_capacity(attempt, attempt["point"])
    if saved is None:
        raise NodeError("unverified", "the attempt has no checked capacity document")
    return saved[2]


def capacity_at(loop, attempt, point):
    """The attempt's capacity document at POINT as (path, document).

    A later application point is read afresh once, even on unchanged
    weights, and that same document serves every use at that point while
    the grant is unchanged."""
    saved = saved_capacity(attempt, point)
    grant = loop.training_grant()
    if saved is not None and grant is not None and all(grant[key] == value for key, value in saved[1].items()):
        return saved[0], saved[2]
    if same_point(point, attempt["point"]):
        raise NodeError("permission-denied", "the training grant changed after the capacity read")
    path, identity, document = capacity_file(loop, attempt, point)
    attempt["point_capacity"] = {"point": dict(point), "name": os.path.basename(path),
                                 "digest": capacity_digest(document), "grant": identity}
    return path, document


def payload_room(document):
    """The longest payload one edit may take under a checked capacity document.

    The per-edit and remaining block payload allowances, the one-unit
    limits as well at zero bond, and the block allowance beside the priced
    header and body."""
    limits, prices = document["limits"], document["prices"]
    if type(prices["zero_bond"]) is not bool:
        raise ValueError("the capacity document has no typed bond mode")
    allowances = [limits["payload_bytes"], limits["block_payload_bytes"]]
    if prices["zero_bond"]:
        unit = document["one_unit_limits"]
        allowances.extend((unit["payload_bytes"], unit["block_payload_bytes"]))
    block = number(prices["block_limit"]) - number(prices["header_bytes"]) - number(prices["body_bytes"])
    return min(block, *map(number, allowances))


def application_capacity(loop, item, ref):
    """Bind the new application to its own capacity without replacing the training inspection."""
    _, document = capacity_at(loop, item, loop.head)
    if document["rules"] != item["head_test"]["rules"]:
        raise NodeError("unverified", "application capacity differs from the checked activity")
    if number(ref["bytes"]) > payload_room(document):
        raise NodeError("too-large", "the payload exceeds the fresh application capacity")
    return {"point": loop.head.copy(), "rules": document["rules"],
            "manifest": document["release"][100:], "rebase": False, "payload_id": ref["id"]}


def same_capacity(expected, actual):
    """Match decoded numeric terms while keeping text and Boolean fields typed."""
    if isinstance(expected, dict):
        return (isinstance(actual, dict) and expected.keys() == actual.keys()
                and all(same_capacity(value, actual[key]) for key, value in expected.items()))
    if type(expected) is int or (type(expected) is str and type(actual) is int):
        try:
            return number(expected) == number(actual)
        except ValueError:
            return False
    return type(expected) is type(actual) and expected == actual


def checked_inspection(loop, attempt, inspection, point=None):
    """Require the trainer to return the same terms and a matching full export binding.

    POINT (the attempt's own by default) names the saved capacity document
    the inspection was given; nothing is read again here."""
    point = point or attempt["point"]
    saved = saved_capacity(attempt, point)
    if saved is None:
        raise NodeError("unverified", "the inspection has no saved capacity document")
    _, identity, document = saved
    grant = loop.training_grant()
    if grant is None or any(grant[key] != value for key, value in identity.items()):
        raise NodeError("permission-denied", "the training grant changed during inspection")
    if not same_point(loop.node.head(), point):
        raise NodeError("wrong-branch", "the checked point changed during inspection")
    binding = inspection["binding"]
    source = inspection["source"]
    if (inspection["ok"] is not True or not HASH.fullmatch(binding["index"])
            or source["binding"] != binding or not same_point(source["head"], document["point"])
            or binding["point"] != document["point"] or binding["rules"] != document["rules"]
            or binding["release"] != document["release"] or binding["manifest"] != document["release"][100:]
            or not same_capacity(document["limits"], binding["limits"])
            or not same_capacity(document, binding["capacity"])):
        raise NodeError("unverified", "the inspected export and capacity terms differ")


def offsets(deadlines):
    """The trial layout relative to its start, from the node's live schedule."""
    for deadline in deadlines:
        try:
            start = number(deadline["start"])
            return {name: number(deadline[name]) - start for name in DEFAULT_OFFSETS}
        except (KeyError, TypeError, ValueError):
            continue
    return dict(DEFAULT_OFFSETS)
