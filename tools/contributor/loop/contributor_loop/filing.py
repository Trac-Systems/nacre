"""The loop's bindings for reviewed builds and local checks."""

import base64
import hashlib
import json
import math
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from . import distill, evidence, inputs, node, plan, sources, store

REVIEW_LIMIT = 1 << 20
PENDING_STATES = ("queued", "running", "paused")


class Reader:
    def __init__(self, data):
        self.data = memoryview(data)
        self.pos = 0
        # Ordinary writes as (tag, encoded destination Region, rank) for the
        # fit selection digest.
        self.writes = []

    def take(self, size):
        if self.pos + size > len(self.data):
            raise ValueError("truncated payload")
        start = self.pos
        self.pos += size
        return self.data[start:self.pos]

    def count(self):
        value = 0
        for shift in range(0, 64, 7):
            byte = self.u8()
            value |= (byte & 127) << shift
            if byte < 128:
                if value >= 1 << 64 or (shift and not byte):
                    raise ValueError("noncanonical payload count")
                return value
        raise ValueError("payload count overflow")

    def u8(self):
        return self.take(1)[0]

    def option(self):
        tag = self.u8()
        if tag not in (0, 1):
            raise ValueError("invalid payload option")
        return tag == 1

    def text(self):
        return bytes(self.take(self.count())).decode()

    def layer(self):
        if not self.option():
            self.take(4)

    def region(self):
        ordinal, = struct.unpack("<Q", self.take(8))
        slot = bytes(self.take(4)) if self.option() else None
        axes = self.count()
        if not 1 <= axes <= 3:
            raise ValueError("invalid payload region")
        shape = [struct.unpack("<II", self.take(8)) for _ in range(axes)]
        if any(start >= end for start, end in shape):
            raise ValueError("empty payload region")
        return ordinal, slot, shape

    def operation(self):
        tag = self.u8()
        if tag in (0, 1):
            begin = self.pos
            region = self.region()
            encoded = bytes(self.data[begin:self.pos])
            axes = region[2]
            sizes = [last - first for first, last in axes]
            rank = 0
            if tag == 0:
                if self.count() != math.prod(sizes):
                    raise ValueError("Replace values do not match the reviewed region")
                self.take(4 * math.prod(sizes))
            else:
                rank, = struct.unpack("<I", self.take(4))
                if len(sizes) != 2 or not 1 <= rank <= 64:
                    raise ValueError("invalid low-rank operation")
                for size in sizes:
                    count = self.count()
                    if count != rank * size:
                        raise ValueError("low-rank factors do not match the reviewed region")
                    self.take(4 * count)
                if bytes(self.take(4)) != struct.pack("<f", 1):
                    rank = None
            self.writes.append((tag, encoded, rank))
            return tag, region
        if tag == 2:
            self.writes.append((tag, None, None))
            return tag, (self.region(), self.region())
        if tag == 3:
            if not self.option():
                self.writes.append((tag, None, None))
                return tag, self.region()
            self.layer()
            self.take(4)
            return 10, None
        if tag in (4, 5, 7):
            self.layer()
            self.take(4)
        elif tag == 8:
            self.take(4)
        elif tag == 9:
            self.take(1)
            if self.option():
                self.layer()
            self.take(4)
        elif tag != 6:
            raise ValueError("unknown payload operation")
        return tag, None


def payload_accesses(raw, *, ordinary_only=False):
    """(rebase flag, regions, structural) of a v2 EditPayload.

    Each region is (ordinal, slot, axes) as encoded; Copy contributes its
    source and destination, Zero its region. STRUCTURAL is True if any
    operation changes or reserves structure, which no region comparison
    can clear."""
    r = Reader(raw)
    if bytes(r.take(2)) != b"\x02\x00":
        raise ValueError("the edit must use format v2")
    r.u8()
    rebase = r.option()
    regions, structural = [], False
    count = r.count()
    if ordinary_only and (not count or rebase):
        raise ValueError("the original ordinary edit must be nonempty and strict")
    for _ in range(count):
        tag, region = r.operation()
        if ordinary_only and tag not in (0, 1):
            raise ValueError("only Replace and LowRankAdd can be rebased")
        if tag in (0, 1) or (tag == 3 and region is not None):
            regions.append(region)
        elif tag == 2:
            regions.extend(region)
        else:
            structural = True
    return rebase, regions, structural


def region_from_wire(value):
    """A Wire<Region> (unpadded base64url) as (ordinal, slot, axes)."""
    if not isinstance(value, str):
        raise ValueError("invalid region encoding")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    r = Reader(raw)
    region = r.region()
    if r.pos != len(raw):
        raise ValueError("trailing bytes after a region")
    return region


def regions_intersect(one, two):
    """Positive overlap on every axis of the same logical owner and slot.
    Different axis counts on one owner cannot be cleared and intersect."""
    if one[0] != two[0] or one[1] != two[1]:
        return False
    if len(one[2]) != len(two[2]):
        return True
    return all(max(a[0], b[0]) < min(a[1], b[1]) for a, b in zip(one[2], two[2]))


def activity_accesses(items, point, after, binding):
    """Read complete logical accesses for each live and recently accepted edit."""
    rows = iter(items)
    seen = set()
    bad = node.NodeError("bad-reply", "the edit activity is incomplete or inconsistent")

    def take(kind):
        entry = next(rows, {})
        if set(entry) != {kind} or not isinstance(entry[kind], dict):
            raise bad
        return entry[kind]

    def part(commit, offset):
        entry = take("part")
        if entry["commit"] != commit or node.number(entry["offset"]) != offset:
            raise bad
        return entry

    def on_branch(at, height):
        return node.same_point(at, {**point, "height": height, "block_id": at["block_id"]})

    def edit(at=None):
        entry = take("edit")
        commit, edit_at = entry["commit"], entry["at"]
        if not inputs.hash_ok(commit) or commit in seen:
            raise bad
        seen.add(commit)
        height = node.number(edit_at["height"])
        if not on_branch(edit_at, height) or (at is not None and not node.same_point(edit_at, at)):
            raise bad
        size = node.number(entry["declaration_bytes"])
        count = node.number(entry["accesses"])
        if not size or not count:
            raise bad
        offset = 0
        while offset < size:
            encoded = part(commit, offset)["declaration"]
            size_read = len(base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True))
            if not 0 < size_read <= size - offset:
                raise bad
            offset += size_read
        accesses, reservations = [], []
        for offset in range(count):
            access = part(commit, offset)
            if "change" in access:
                if accesses or node.number(access["change"]) != offset:
                    raise bad
                layer = access["layer"]
                if layer is None:
                    reservations.append("")
                elif layer == "AQ":
                    reservations.append("mtp.")
                else:
                    raw = base64.b64decode(layer + "=" * (-len(layer) % 4), altchars=b"-_", validate=True)
                    if len(raw) != 5 or raw[0] != 0:
                        raise bad
                    reservations.append("layers.%d." % int.from_bytes(raw[1:], "little"))
            else:
                _, slot, axes = region_from_wire(access["region"])
                slot = None if slot is None else int.from_bytes(slot, "little")
                owner, shape = access["owner"], access["shape"]
                if (not isinstance(owner, str) or not owner or slot != access["slot"]
                        or node.number(access["mode"]) not in (0, 1) or len(axes) != len(shape)
                        or any(hi > node.number(dim) for (_, hi), dim in zip(axes, shape))):
                    raise bad
                accesses.append((owner, slot, axes))
        return (height, commit), (None if at is None else height, accesses, reservations)

    try:
        header = take("header")
        origin = header["from"]
        if (not on_branch(origin, after) or not node.same_point(header["at"], point)
                or any(not inputs.hash_ok(header[key]) for key in ("from_rules", "rules", "from_model", "model"))
                or any(header[key] != binding[key] for key in ("rules", "model") if key in binding)
                or node.number(header["blocks"]) != node.number(point["height"]) - after):
            raise bad
        activity = []
        previous = (-1, "")
        for _ in range(node.number(header["live"])):
            key, accesses = edit()
            if not previous < key or key[0] > node.number(point["height"]):
                raise bad
            previous = key
            activity.append(accesses)
        parent, accepted = origin["block_id"], 0
        for height in range(after + 1, node.number(point["height"]) + 1):
            block = take("block")
            at = block["at"]
            if not on_branch(at, height) or block["parent"] != parent:
                raise bad
            parent = at["block_id"]
            for _ in range(node.number(block["accepted"])):
                _, accesses = edit(at)
                activity.append(accesses)
                accepted += 1
        if parent != point["block_id"] or accepted != node.number(header["accepted"]) or next(rows, None) is not None:
            raise bad
        return activity
    except (ValueError, KeyError, TypeError):
        raise bad from None


def rank_gradient_groups(groups, inspection, activity, turn):
    """Rank complete write groups by live conflicts and their last conflicting landing."""
    shapes = plan.region_shapes(inspection)
    first = turn % len(groups)

    def score(group):
        selected = plan.expand_regions(group, shapes)
        writes = []
        for name, rows in selected.items():
            shape = shapes[name]
            if rows is None or any(type(dim) is not int or dim <= 0 for dim in shape):
                raise plan.PlanError("the inspection has no checked shape for %s" % name)
            writes.append((name, None, [rows] + [(0, size) for size in shape[1:]]))
        live, latest = 0, -1
        for height, accesses, reservations in activity:
            if (any(name.startswith(prefix) for name in selected for prefix in reservations)
                    or any(regions_intersect(ours, theirs) for ours in writes for theirs in accesses)):
                if height is None:
                    live += 1
                else:
                    latest = max(latest, height)
        return live, latest

    count, _, group = min(((*score(group), group) for group in groups[first:] + groups[:first]),
                          key=lambda ranked: ranked[:2])
    return group, count


def verify_recipe(raw, attempt, inspection):
    chosen = attempt["plan"]
    method = chosen["method"]
    r = Reader(raw)
    if bytes(r.take(2)) != b"\x02\x00":
        raise ValueError("the reviewed edit must use format v2")
    kind = r.u8()
    if (kind > 4 or r.option() or (method == "weight-space" and kind not in (0, 1))
            or (inspection["zero_model"] and kind != 0)):
        raise ValueError("the reviewed edit must be an ordinary v2 edit with rebase false")
    count = r.count()
    if not 1 <= count <= min(len(raw), (inspection.get("recipe_limits") or {}).get("operations", 65536)):
        raise ValueError("invalid payload operation count")
    operations = [r.operation() for _ in range(count)]
    if method != "grow" and any(tag > 3 for tag, _ in operations):
        raise ValueError("a weight-only plan emitted structure")
    start = r.pos
    limits = inspection.get("recipe_limits") or {}
    if len(raw) - start > limits.get("recipe_bytes", inputs.RECIPE_BYTES):
        raise ValueError("encoded recipe exceeds the active byte limit")
    method_id = "trainer/weight-space/v1" if method == "weight-space" else "trainer/" + method
    if bytes(r.take(2)) != b"\x01\x00" or r.text() != method_id or r.count():
        raise ValueError("the encoded recipe method or probes do not match the reviewed plan")
    ordered = [attempt["inputs"][item["source"]] for item in chosen["data"]]
    if r.count() != len(ordered):
        raise ValueError("the encoded recipe data count does not match the selected streams")
    for item in ordered:
        if bytes(r.take(32)).hex() != item["recipe_input"] or r.text() != item["license"] or r.option():
            raise ValueError("an encoded DataRef does not match its prepared stream, license or order")
    if r.text() != ("none" if method == "weight-space" else "adamw"):
        raise ValueError("the encoded optimizer does not match the reviewed method")
    settings = bytes(r.take(r.count()))
    inputs.recipe_bound(chosen["assist"], ordered, settings_bytes=len(settings), limits=limits)
    seed = evidence.digest(b"nacre-contributor-trainer-seed" + struct.pack("<Q", chosen["seed"]))
    if bytes(r.take(32)).hex() != seed or r.u8() != 1:
        raise ValueError("the encoded seed or origin differs from the reviewed plan")
    assist, = chosen["assist"]
    if r.text() != assist["model"] or r.count() != len(assist["request_ids"]):
        raise ValueError("the encoded model origin is incomplete")
    if [r.text() for _ in assist["request_ids"]] != assist["request_ids"] or r.pos != len(raw):
        raise ValueError("the encoded provider request order does not match the review")
    if method == "weight-space":
        verify_analytic(settings, chosen, attempt["parent"]["manifest"], ordered, operations, inspection)
        return None
    return selection_digest(r.writes)


def selection_digest(writes):
    """SHA-256 of the ordered ordinary NBE (tag, destination, rank) tuples.

    Only Replace and unit-scale LowRankAdd writes have a fit selection;
    any other ordinary write leaves the fitted export unverifiable."""
    digest = hashlib.sha256(inputs.varint(len(writes)))
    for tag, region, rank in writes:
        if tag not in (0, 1) or rank is None:
            raise ValueError("the fitted export has a write without a fit selection")
        digest.update(bytes([tag]) + region + struct.pack("<I", rank))
    return digest.hexdigest()


def requested_plan(chosen):
    """The reviewed form of the plan the trainer ran: training settings only.

    The validation schedule stays private, as in the trainer's encoded
    settings, and the node compares the rest with the payload's settings."""
    private = set(plan.EARLY_STOP_FIELDS)
    return {"method": chosen["method"], "regions": list(chosen["regions"]),
            "data": [{"source": item["source"], "weight": float(item["weight"])} for item in chosen["data"]],
            "seed": chosen["seed"],
            "hyper": {key: value for key, value in chosen["hyper"].items() if key not in private},
            "budget": {"seconds": whole(chosen["budget"]["seconds"]), "memory_gb": chosen["budget"]["memory_gb"],
                       "steps": chosen["budget"]["steps"]}}


def whole(seconds):
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or seconds != int(seconds) or seconds <= 0:
        raise ValueError("the reviewed plan budget needs whole seconds")
    return int(seconds)


def checked_fit(attempt, selection):
    """The private fit of a gradient or grow attempt, bound to its payload and plan."""
    recipe = store.read_json(os.path.join(attempt["dir"], attempt.get("output", "out"), "recipe.json"), None)
    if not isinstance(recipe, dict):
        raise ValueError("the fitted attempt has no private recipe")
    fit, retained, requested = recipe.get("fit"), recipe.get("retained_count"), recipe.get("requested_plan")
    if (not isinstance(fit, dict) or set(fit) != {"version", "selection"} or type(fit["version"]) is not int
            or fit["version"] != 1 or fit["selection"] != selection):
        raise ValueError("the private fit selection does not match the payload writes")
    if type(retained) is not int or retained < 0:
        raise ValueError("the private fit has no retained count")
    if (not isinstance(requested, dict) or recipe.get("payload") != attempt["payload"]["id"]
            or any(requested.get(key) != attempt["plan"][key] for key in ("method", "regions", "data", "seed"))
            or {key: value for key, value in (requested.get("hyper") or {}).items()
                if key not in plan.EARLY_STOP_FIELDS and key != "device"}
            != {key: value for key, value in attempt["plan"]["hyper"].items()
                if key not in plan.EARLY_STOP_FIELDS and key != "device"}):
        raise ValueError("the trainer's requested plan differs from the reviewed plan")
    return {"version": 1, "retained": retained, "selection": selection}


def verify_analytic(settings, chosen, manifest, ordered, operations, inspection):
    r = Reader(settings)
    if bytes(r.take(2)) != b"\x01\x00":
        raise ValueError("the analytic recipe version is unsupported")
    branch = r.u8()
    if (branch not in (0, 1) or (inspection["zero_model"] and branch != 0)
            or (branch == 0 and set(chosen["regions"]) != set(plan.BOOTSTRAP_REGIONS))
            or bytes(r.take(32)).hex() != manifest):
        raise ValueError("the analytic recipe names the wrong branch or parent")
    hyper = {**plan.EFFECTIVE_DEFAULTS["weight-space"], **chosen["hyper"]}
    expected = struct.pack("<IIIId", hyper["seq_len"], hyper["windows"], hyper["validation_windows"],
                           hyper["rank"], hyper["ridge"])
    scales = hyper["scales"]
    encoded_scales = inputs.varint(len(scales)) + b"".join(struct.pack("<d", value) for value in scales)
    if bytes(r.take(len(expected))) != expected or bytes(r.take(len(encoded_scales))) != encoded_scales:
        raise ValueError("the analytic settings diverge from the effective plan")
    winner, = struct.unpack("<I", r.take(4))
    width = r.count()
    if winner >= len(scales) or not 1 <= width <= hyper["rank"]:
        raise ValueError("the analytic recipe selected an invalid scale or width")
    columns = [struct.unpack("<I", r.take(4))[0] for _ in range(width)]
    if (sorted(set(columns)) != columns or columns[-1] >= inspection["H"]
            or (inspection["zero_model"] and columns[0] != 0) or r.count() != len(ordered)):
        raise ValueError("the analytic recipe lists invalid columns or inputs")
    for item, stream in zip(chosen["data"], ordered):
        if bytes(r.take(8)) != struct.pack("<d", item["weight"]) or bytes(r.take(32)).hex() != stream["index_sha256"]:
            raise ValueError("the analytic recipe order, weight or index differs")
    if r.pos != len(settings) or any(tag != 0 for tag, _ in operations):
        raise ValueError("the analytic write contains unsupported settings or operations")
    shapes = [(slot, axes) for _, (_, slot, axes) in operations]
    if branch == 0:
        span = columns[0], columns[0] + width
        if columns != list(range(*span)) or shapes != [
                (None, [(0, inspection["V"]), span]), (None, [span]), (None, [(0, inspection["V"]), span])]:
            raise ValueError("the first analytic program does not match its contiguous column span")
    elif shapes != [(None, [(0, inspection["V"]), (column, column + 1)]) for column in columns]:
        raise ValueError("the later analytic program does not match its head columns")
    ordinals = inspection.get("tensor_ordinals")
    if ordinals:
        names = plan.BOOTSTRAP_REGIONS if branch == 0 else ["lm_head.weight"] * width
        if [region[0] for _, region in operations] != [ordinals[name] for name in names]:
            raise ValueError("the analytic write targets a different tensor")


def hash_list(value):
    """A 32-byte hash as the node's JSON form: a list of 32 integers."""
    raw = bytes.fromhex(value)
    if len(raw) != 32:
        raise ValueError("a review hash must have 32 bytes")
    return list(raw)


def review_runs(assist, streams, steering, *, provision="teacher"):
    """Group the ordered request IDs into the node's checked runs.

    Fetched data requires exactly one contributor run. For teacher data,
    teacher runs come first in the order of their first contributing record,
    each with its retained steps in execution order; one contributor run of
    the accepted steering envelope follows. A request that appears in two
    runs, out of order or without evidence invalidates the review."""
    if not assist:
        raise ValueError("a reviewed build needs a model origin")
    model, = assist
    if provision == "fetched":
        if (not steering or not streams or any("teacher" in stream for stream in streams)
                or model["model"] != steering.get("model") or not model["request_ids"]
                or model["request_ids"] != steering.get("request_ids")
                or len(model["request_ids"]) != len(steering.get("evidence") or [])):
            raise ValueError("fetched review needs only the complete contributor run")
    elif provision != "teacher":
        raise ValueError("unknown review provisioning mode")
    positions, evidence_refs = {}, {}
    for stream in (streams if provision == "teacher" else ()):
        teacher = stream["teacher"]
        for rid in teacher["request_ids"]:
            where = tuple(teacher["positions"][rid])
            if positions.setdefault(rid, ("teacher",) + where) != ("teacher",) + where:
                raise ValueError("a teacher request has conflicting evidence")
            evidence_refs[rid] = tuple(teacher["requests"][rid])
    steering = steering or {}
    for rid, ref in zip(steering.get("request_ids", []), steering.get("evidence", [])):
        if rid in positions:
            raise ValueError("a steering request repeats a teacher request")
        positions[rid] = ("contributor",) + tuple(steering["positions"][rid])
        evidence_refs[rid] = tuple(ref)
    runs = []
    for rid in model["request_ids"]:
        if rid not in positions:
            raise ValueError("a recipe request lacks its node evidence")
        role, run, step = positions[rid]
        if not runs or runs[-1]["id"] != run:
            if any(item["id"] == run for item in runs):
                raise ValueError("a node run contributes out of order")
            runs.append({"id": run, "role": role, "steps": []})
        runs[-1]["steps"].append({"ordinal": step, "request": rid, "ref": evidence_refs[rid]})
    roles = [item["role"] for item in runs]
    if provision == "fetched":
        if (roles != ["contributor"] or len(set(model["request_ids"])) != len(model["request_ids"])
                or any(step["ordinal"] != i for i, step in enumerate(runs[0]["steps"]))):
            raise ValueError("fetched review needs a single ordered contributor run")
    elif (not roles or roles[0] != "teacher" or roles.count("contributor") > 1
          or ("contributor" in roles and roles[-1] != "contributor")):
        raise ValueError("the reviewed runs need teacher runs first and at most one final steering run")
    return runs


def envelope(content):
    """The first JSON object of the final steering reply, as the node reads it."""
    decoder = json.JSONDecoder()
    for offset, char in enumerate(content):
        if char == "{":
            try:
                value, _ = decoder.raw_decode(content, offset)
            except ValueError:
                continue
            return value
    raise ValueError("the steering reply holds no plan envelope")


def transform(provenance):
    """The reviewed category transform of a distilled shard, or None."""
    if provenance["generator"]["kind"] != "distill":
        return None
    template = provenance["template"]
    return {"category": template["id"], "check": template["check"],
            "prompts": {"system": template["prompts"]["system"], "user": template["prompts"]["user"]},
            "answer": {"system": template["answer"]["system"], "user": template["answer"]["user"]},
            "topics": list(template["topics"]), "max_record_chars": template["max_record_chars"]}


def review_origin(attempt):
    """The training point O of the attempt, bound by every new review in both modes."""
    point = attempt["point"]
    return {"height": int(point["height"]), "block_id": hash_list(point["block_id"])}


def review_planning(attempt):
    """Bind the original request and the finalized trainer plan to a steered review."""
    steering = attempt["steering"]
    chosen = attempt["plan"]
    return {
        "planning": {"request": steering["request"], "selected": steering["model"],
                     "arrived_ms": steering["arrived_ms"],
                     "effective": {key: chosen[key] for key in ("method", "regions", "data", "seed", "hyper", "budget")}},
    }


def stage_download(directory, registry, ident, expected, add, remaining):
    """Bind the downloaded bytes and, for Git, all trees needed to replay selection."""
    from fetch import checked_directory, git, read_regular, verified_fetched
    from fetch_pins import approval, path_parts

    if not sources.SOURCE_ID.fullmatch(ident):
        raise ValueError("invalid fetched source ID")
    root = Path(directory) / ident
    record, digest = verified_fetched(root, registry)
    if record["version"] != 1 or digest != expected:
        raise ValueError("download differs from the prepared source")
    entry = record["approval"]
    files = record["files"]
    total = sum(row["bytes"] for row in files)
    if total > remaining():
        raise ValueError("download exceeds the review allowance")
    manifest = {"version": 1, "approval": approval(entry), "files": []}
    if record["format"] == "git-tree":
        folder = checked_directory(root / "repo")
        commit = record["git"]
        extensions = record["extensions"]
        if entry.get("fetch_pin") != {"git": commit, "extensions": extensions}:
            raise ValueError("Git selection requires the approved commit and extensions")

        def git_object(kind, oid):
            size = int(git(folder, "cat-file", "-s", oid))
            if not 0 <= size <= remaining():
                raise ValueError("Git proof exceeds the review allowance")
            raw = git(folder, "cat-file", kind, oid)
            if len(raw) != size:
                raise ValueError("Git proof changed during staging")
            return hash_list(add("git-object", raw))

        tree = record["evidence"]["tree"]
        trees = {tree}
        for row in git(folder, "ls-tree", "-r", "-d", "-z", tree).split(b"\0"):
            if row:
                trees.add(row.split(b"\t", 1)[0].split()[2].decode("ascii"))
        manifest["git"] = {"commit": git_object("commit", commit), "extensions": extensions,
                           "trees": [{"id": oid, "digest": git_object("tree", oid)} for oid in sorted(trees)]}
    else:
        folder = checked_directory(root / "files")
        if (len(files) != 1 or entry["revision"] != files[0]["sha256"]
                or entry["url"].rsplit("/", 1)[-1] != files[0]["path"]
                or not files[0]["path"].endswith((".json", ".jsonl", ".txt", ".md"))):
            raise ValueError("a single plain file must be approved by content digest")
    for row in files:
        path = folder
        *parents, filename = path_parts(row["path"])
        for parent in parents:
            path = checked_directory(path / parent)
        raw = read_regular(path / filename, min(remaining(), row["bytes"]), owned=True)
        if len(raw) != row["bytes"] or evidence.sha(raw) != row["sha256"]:
            raise ValueError("fetched file changed during review")
        manifest["files"].append({"path": row["path"], "bytes": len(raw), "sha256": hash_list(row["sha256"]),
                                  "digest": hash_list(add("fetched-file", raw))})
    return hash_list(add("fetched", evidence.compact(manifest))), total


def stage(data_root, attempt, payload, grant, journal, storage_limit=None, *, settings, replace=False):
    """Publish `training/teacher-<work>-<payload>/` in the node's review format.

    SETTINGS carries the checked catalog object, the gate sizing (held-out
    window length and count), the margins and the review's work budget.
    Every object is a top-level file named by its digest; the directory is
    renamed into place last, and an existing one must match byte for byte.
    REPLACE is set only for an attempt that has not staged its review yet:
    the same payload trained again from another training point then
    retires the ended attempt's directory, whose origin differs."""
    training = os.path.join(data_root, "training")
    provision = grant.get("provision", "teacher")
    fetched = provision == "fetched"
    if fetched != bool(attempt.get("fetched_dir")) or fetched and attempt.get("teacher_dir"):
        raise ValueError("review inputs do not match the grant")
    if not os.path.isdir(training) or os.path.islink(training):
        raise ValueError("the node lacks a checked private training directory")
    inspection = store.read_json(os.path.join(attempt["dir"], "inspection.json"))
    selection = verify_recipe(payload, attempt, inspection)
    fitted = {}
    if selection is not None:
        fitted = {"requested_plan": requested_plan(attempt["plan"]), "fit": checked_fit(attempt, selection)}
    ref = attempt["payload"]
    name = "teacher-%s-%s" % (grant["work"], ref["id"])
    destination = os.path.join(training, name)
    chosen = attempt["plan"]
    benchmark = attempt["benchmark"]
    parent = attempt["parent"]
    objects = {}
    files = {}
    # STORAGE_LIMIT is the allowance left beside everything already stored;
    # only a new review directory takes more: its payload, objects and index.
    charged = storage_limit is not None and not os.path.lexists(destination)
    # Replay reads the payload twice and charges each evidence reference. A
    # later application also verifies an equal-length copy against the
    # immutable original review: two more payload reads.
    read_bytes = 4 * len(payload) + settings["catalog_bytes"]

    stored_bytes = 0

    def remaining():
        room = settings["budget"]["memory_bytes"] - len(payload) - stored_bytes
        if charged:
            room = min(room, storage_limit - len(payload) - stored_bytes)
        return min(room, inputs.REF_BYTES)

    def add(kind, raw, digest=None):
        nonlocal read_bytes, stored_bytes
        digest = digest or evidence.digest(raw)
        prior = objects.get(digest)
        if prior is not None and prior["kind"] != kind:
            raise ValueError("review digest has conflicting object kinds")
        if prior is None:
            if fetched and (not raw or len(raw) > remaining()):
                raise ValueError("fetched review exceeds its resource allowance")
            if charged and len(payload) + stored_bytes + len(raw) > storage_limit:
                raise ValueError("teacher review exceeds its storage allowance")
            objects[digest] = {"kind": kind, "digest": hash_list(digest), "bytes": len(raw)}
            files[digest] = bytes(raw)
            stored_bytes += len(raw)
        read_bytes += len(raw)
        return digest

    def read(path, limit, expected=None):
        if fetched:
            limit = min(limit, remaining())
        details, raw = inputs.checked_file(path, limit, keep=True)
        if expected is not None and details["sha256"] != expected:
            raise ValueError("review input changed")
        return bytes(raw)

    catalog = settings["catalog"]
    catalog_object = evidence.compact({
        "network": catalog["network"], "fork": catalog["fork"], "pool": hash_list(catalog["pool"]),
        "tokenizer": hash_list(catalog["tokenizer"]),
        "documents": [hash_list(item) for item in sorted(set(catalog["documents"]))]})
    catalog_digest = add("catalog", catalog_object)
    prefix = os.path.splitext(settings["heldout_path"])[0]
    held_tokens = read(settings["heldout_path"], inputs.REF_BYTES, benchmark["binary"]["sha256"])
    held_index = read(prefix + ".idx", inputs.REF_BYTES, benchmark["index"]["sha256"])
    offsets = inputs.index_offsets(held_index, len(held_tokens) // 4)
    heldout = {
        "origin": provision, "tokenizer": hash_list(catalog["tokenizer"]), "catalog": hash_list(catalog_digest),
        "tokens": hash_list(add("heldout-tokens", held_tokens)), "index": hash_list(add("index", held_index)),
        "targets": offsets[-1] - (len(offsets) - 1), "length": settings["length"],
        "windows": settings["windows"], "split": benchmark["split"]}
    if fetched:
        from fetch import Registry

        registry = Registry(Path(data_root) / "contributor" / "sources.json")
        downloads = {}

        def download(ident, expected):
            nonlocal read_bytes
            if ident not in downloads:
                try:
                    proof, size = stage_download(attempt["fetched_dir"], registry, ident, expected, add, remaining)
                except subprocess.SubprocessError:
                    raise ValueError("the reviewed Git objects are unavailable") from None
                downloads[ident] = (proof, size, expected)
            proof, size, digest = downloads[ident]
            if digest != expected:
                raise ValueError("training and held-out pins disagree")
            # After initial verification, replay rereads the manifest and files once
            # per appearance in the held-out and training inventories.
            read_bytes += len(files[bytes(proof).hex()]) + size
            return proof, size

        manifest = store.decode_json(read(os.path.join(os.path.dirname(prefix), "manifest.json"),
                                          inputs.REF_BYTES, benchmark["manifest_sha256"]))
        retained = {ident: [] for ident in sorted(manifest["sources"])}
        for row in manifest["heldout"]["items"]:
            retained[row["source"]].append(row["line"])
        heldout["sources"] = [
            {"id": ident, "fetched": download(ident, manifest["sources"][ident]["fetched_sha256"])[0],
             "retained": lines} for ident, lines in retained.items()]
    heldout_raw = evidence.compact(heldout)
    heldout_digest = add("heldout", heldout_raw)
    if fetched:
        # The source approval check and record replay both read the held-out object.
        read_bytes += len(heldout_raw)

    streams = [attempt["inputs"][item["source"]] for item in chosen["data"]]
    selected = []
    for item, stream in zip(chosen["data"], streams):
        ident = item["source"]
        if fetched:
            proof, size = download(ident, stream["fetched_sha256"])
        else:
            shard = os.path.join(attempt["teacher_dir"], ident)
            original = read(os.path.join(shard, "data.jsonl"), distill.MAX_SHARD_BYTES)
            if evidence.sha(original) != stream["revision"]:
                raise ValueError("a teacher shard changed after its approval")
            provenance_raw = read(os.path.join(shard, "provenance.json"), REVIEW_LIMIT)
            size = len(original)
        tokens = read(stream["path"], inputs.REF_BYTES, stream["sha256"])
        index = read(stream["index"], inputs.REF_BYTES, stream["index_sha256"])
        sidecar = store.decode_json(read(os.path.splitext(stream["path"])[0] + ".json", inputs.REF_BYTES,
                                         stream["sidecar_sha256"]))
        retained = [record["line"] for record in sidecar["records"]]
        if (len(retained) + 1 != len(inputs.index_offsets(index, len(tokens) // 4))
                or any(type(line) is not int or line < 0 for line in retained)
                or retained != sorted(set(retained))):
            raise ValueError("the prepared stream does not bind its retained records")
        selected.append({
            "id": ident, "revision": stream["revision"], "license": stream["license"],
            "source_bytes": size, "content": hash_list(add("tokens", tokens, stream["recipe_input"])),
            "bytes": len(tokens), "weight": float(item["weight"]), "index": hash_list(add("index", index)),
            "index_sha256": hash_list(stream["index_sha256"])})
        if fetched:
            selected[-1].update(fetched=proof, retained=retained)
        else:
            selected[-1].update(jsonl=hash_list(add("jsonl", original)),
                                provenance=hash_list(add("provenance", provenance_raw)), retained=retained,
                                transform=transform(store.decode_json(provenance_raw)))
    runs = []
    steering = None
    for run in review_runs(chosen["assist"], streams, attempt.get("steering"), provision=provision):
        steps = []
        for step in run["steps"]:
            request, reply = journal.read(list(step["ref"]))
            job = evidence.compact(request["job"])
            steps.append({"ordinal": step["ordinal"], "request": step["request"],
                          "job": hash_list(add("job", job)),
                          "reply": hash_list(add("reply", reply["content"].encode()))})
        if run["role"] == "contributor":
            steering = envelope(reply["content"])
        runs.append({"id": run["id"], "role": run["role"], "steps": steps})
    budget = settings["budget"]
    review = {
        "version": 1, "principal": grant["principal"], "network": grant["network"], "fork": grant["fork"],
        "work": hash_list(grant["work"]), "filing": hash_list(grant["filing"]),
        "parent_rules": hash_list(parent["rules"]), "parent_manifest": hash_list(parent["manifest"]),
        "origin": review_origin(attempt),
        "payload": hash_list(ref["id"]), "payload_bytes": ref["bytes"], "method": chosen["method"],
        "budget": {"device_millis": budget["device_millis"], "memory_bytes": budget["memory_bytes"],
                   "read_bytes": read_bytes},
        "seed": chosen["seed"], "tokenizer": hash_list(catalog["tokenizer"]), "catalog": hash_list(catalog_digest),
        "heldout": hash_list(heldout_digest), "transform_version": 1,
        "steering": steering, **fitted, "margins": settings["margins"],
        "sources": selected, "runs": runs, "objects": list(objects.values())}
    if fetched:
        review.update(provision=provision, author=hash_list(grant["account"]))
    if steering is not None:
        review.update(review_planning(attempt))
    raw = evidence.compact(review)
    if len(raw) > REVIEW_LIMIT:
        raise ValueError("the teacher review index exceeds the local byte limit")
    if charged and len(payload) + sum(len(item) for item in files.values()) + len(raw) > storage_limit:
        raise ValueError("teacher review exceeds its storage allowance")
    stale = None
    if os.path.lexists(destination):
        if not distill.valid_root(destination):
            raise ValueError("the existing teacher review directory is not private")
        if store.private_read(destination, ("review.json",), REVIEW_LIMIT) != raw:
            if not replace:
                raise ValueError("an existing teacher review has different inputs")
            stale = destination
    if stale is not None:
        # The allowance already counts the retired directory it frees.
        retired = sum(os.lstat(os.path.join(stale, name)).st_size for name in os.listdir(stale))
        if (storage_limit is not None
                and len(payload) + sum(len(item) for item in files.values()) + len(raw) > storage_limit + retired):
            raise ValueError("teacher review exceeds its storage allowance")
    elif os.path.lexists(destination):
        # Stream and hash the existing copy: no second payload-sized buffer.
        details, _ = inputs.checked_file(os.path.join(destination, "edit-payload.nbe"), len(payload))
        if details != {"sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload)}:
            raise ValueError("an existing teacher review has different payload bytes")
        expected = {"review.json", "edit-payload.nbe", *files}
        if set(os.listdir(destination)) != expected:
            raise ValueError("an existing teacher review has a different inventory")
        return {"dir": destination, "review": evidence.digest(raw), "heldout": heldout_digest}
    directory = tempfile.mkdtemp(prefix=".teacher-review-", dir=training)
    retired_dir = None
    try:
        for digest, content in files.items():
            store.write_atomic(os.path.join(directory, digest), content)
        store.write_atomic(os.path.join(directory, "edit-payload.nbe"), payload)
        store.write_atomic(os.path.join(directory, "review.json"), raw)
        store._fsync_dir(directory)
        if stale is not None:
            retired_dir = tempfile.mkdtemp(prefix=".teacher-retired-", dir=training)
            os.rename(stale, os.path.join(retired_dir, "review"))
            store._fsync_dir(training)
        os.rename(directory, destination)
        store._fsync_dir(training)
        return {"dir": destination, "review": evidence.digest(raw), "heldout": heldout_digest}
    finally:
        if os.path.exists(directory):
            shutil.rmtree(directory)
        if retired_dir is not None and os.path.exists(retired_dir):
            shutil.rmtree(retired_dir)


def application_name(grant, payload_id, block_id):
    return "teacher-%s-%s-%s" % (grant["work"], payload_id, block_id)


def stage_application(data_root, grant, original, payload, application, storage_limit=None):
    """Publish `training/teacher-<work>-<payload>-<block>/` for a result applied at H.

    ORIGINAL is the strict version 1 stage: its directory, payload reference
    and training point O. PAYLOAD holds the exact application bytes;
    APPLICATION holds H, the effective rules and manifest at H, the rebase
    flag and the application payload ID. Only `edit-payload.nbe` and the
    closed version 2 `review.json` are published; evidence objects stay in
    the original directory, which is never changed. An existing directory
    is reused only on an exact match. Returns {dir, review, original_review}."""
    training = os.path.join(data_root, "training")
    if not os.path.isdir(training) or os.path.islink(training):
        raise ValueError("the node lacks a checked private training directory")
    origin, point = original["point"], application["point"]
    if (int(point["height"]) <= int(origin["height"]) or point["network"] != origin["network"]
            or point["fork"] != origin["fork"]):
        raise ValueError("an application review needs a later point on the training branch")
    raw_review = store.private_read(original["dir"], ("review.json",), REVIEW_LIMIT)
    review = store.decode_json(raw_review)
    ref = original["payload"]
    if isinstance(ref.get("bytes"), bool) or not isinstance(ref.get("bytes"), int) or ref["bytes"] <= 0:
        raise ValueError("the original review has no payload length")
    # The strict stage's payload is read up to its own reviewed length only.
    _, strict = inputs.checked_file(os.path.join(original["dir"], "edit-payload.nbe"), ref["bytes"], keep=True)
    strict = bytes(strict)
    if (review.get("version") != 1 or review.get("payload") != hash_list(ref["id"])
            or review.get("payload_bytes") != ref["bytes"] or len(strict) != ref["bytes"]
            or review.get("work") != hash_list(grant["work"])
            or (review.get("network"), review.get("fork")) != (grant["network"], grant["fork"])):
        raise ValueError("the original review does not match the strict payload")
    strict_flag, _, _ = payload_accesses(strict)
    flag, _, _ = payload_accesses(payload)
    rebase = application["rebase"]
    if strict_flag or flag is not rebase or len(payload) != len(strict):
        raise ValueError("the application payload does not keep the strict layout and flag")
    if rebase:
        expected = strict[:3] + b"\x01" + strict[4:]
        if payload != expected:
            raise ValueError("a rebased payload may change only its rebase flag")
    elif payload != strict:
        raise ValueError("a disjoint path keeps the strict payload bytes")
    if not rebase and application["payload_id"] != ref["id"]:
        raise ValueError("a strict application keeps the original payload ID")
    document = {
        "version": 2, "network": grant["network"], "fork": grant["fork"], "work": hash_list(grant["work"]),
        "origin": {"height": int(origin["height"]), "block_id": hash_list(origin["block_id"])},
        "original_payload": hash_list(ref["id"]), "original_payload_bytes": ref["bytes"],
        "original_review": hash_list(evidence.digest(raw_review)),
        "application": {"height": int(point["height"]), "block_id": hash_list(point["block_id"])},
        "parent_rules": hash_list(application["rules"]), "parent_manifest": hash_list(application["manifest"]),
        "payload": hash_list(application["payload_id"]), "payload_bytes": len(payload), "rebase": rebase}
    raw = evidence.compact(document)
    name = application_name(grant, application["payload_id"], point["block_id"])
    destination = os.path.join(training, name)
    result = {"dir": destination, "review": evidence.digest(raw), "original_review": evidence.digest(raw_review)}
    if os.path.lexists(destination):
        if not distill.valid_root(destination):
            raise ValueError("the existing application review directory is not private")
        if (set(os.listdir(destination)) != {"review.json", "edit-payload.nbe"}
                or store.private_read(destination, ("review.json",), REVIEW_LIMIT) != raw
                or inputs.checked_file(os.path.join(destination, "edit-payload.nbe"), len(payload))[0]
                != {"sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload)}):
            raise ValueError("an existing application review differs")
        return result
    if storage_limit is not None and len(payload) + len(raw) > storage_limit:
        raise ValueError("the application review exceeds its storage allowance")
    directory = tempfile.mkdtemp(prefix=".teacher-application-", dir=training)
    try:
        store.write_atomic(os.path.join(directory, "edit-payload.nbe"), payload)
        store.write_atomic(os.path.join(directory, "review.json"), raw)
        store._fsync_dir(directory)
        os.rename(directory, destination)
        store._fsync_dir(training)
        return result
    finally:
        if os.path.exists(directory):
            shutil.rmtree(directory)


def gate_measurements(attempt, reply, validation, review_digest, heldout_windows):
    """The node's `teacher-gate-<work>-<build>.json` for a passing comparison.

    It binds the exact build and check jobs, review, point and payload to the
    validation sums and the paired held-out window sums in 2^-32 nat ticks."""
    heldout = reply["heldout"]
    parent, child = heldout["parent_window_ticks"], heldout["child_window_ticks"]
    sums = [[int(before), int(after)] for before, after in zip(parent, child)]
    if (len(parent) != len(child) or len(sums) != heldout_windows
            or any(type(value) is not int or value < 0 for pair in zip(parent, child) for value in pair)):
        raise ValueError("the comparison lacks one exact tick sum per held-out window")
    before, after = validation["loss_before_ticks"], validation["loss_after_ticks"]
    targets = validation["validation_targets"]
    if (any(type(value) is not int for value in (before, after, targets))
            or targets <= 0 or not 0 <= after < before):
        raise ValueError("the validation sums are missing or did not improve")
    point = attempt["build_point"]
    return {"version": 1, "build": hash_list(attempt["build_job"]), "review": hash_list(review_digest),
            "check": hash_list(attempt["check_job"]), "block": hash_list(point["block_id"]),
            "height": int(point["height"]), "payload": hash_list(attempt["payload"]["id"]),
            "payload_bytes": attempt["payload"]["bytes"], "heldout": hash_list(attempt["review_heldout"]),
            "validation_targets": targets, "validation_parent": before, "validation_child": after,
            "loss_sums": sums}


def write_gate(data_root, grant, attempt, measurements):
    name = "teacher-gate-%s-%s.json" % (grant["work"], attempt["build_job"])
    store.write_atomic(os.path.join(data_root, "training", name), evidence.compact(measurements))
    return name
